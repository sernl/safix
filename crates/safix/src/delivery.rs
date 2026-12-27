//! `safix run` and `safix env`: argument reading and the order of the steps.
//!
//! Every decision about what is delivered, under which variable, and what is
//! refused is [`safix_core::deliver`]'s; this module reads the words, opens the
//! workspace, and keeps the order in which a refusal can still come before a
//! decryption.

use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::process::ExitCode;

use safix_core::Error;
use safix_core::access::{self, Access, Mode, Supplied};
use safix_core::deliver::redact::{self, Redactor};
use safix_core::deliver::{self, Child, Files, Masking, Selection, format::Format};
use safix_core::scratch;
use safix_core::set;

use crate::grammar;
use crate::reporter::{self, Refusal};
use crate::stream;

/// What the selection flags and the user slot said.
pub(crate) struct Chosen {
    pub(crate) selection: Option<Selection>,
    pub(crate) user: Option<String>,
}

impl Chosen {
    /// Record one selection flag, refusing a second kind.
    fn select(&mut self, selection: Selection, form: &'static str) -> Result<(), Refusal> {
        match (&mut self.selection, selection) {
            (None, selection) => self.selection = Some(selection),
            (Some(Selection::Only(names)), Selection::Only(more)) => names.extend(more),
            _ => return Err(Refusal::Usage { form }),
        }
        Ok(())
    }

    /// The selection, refused when none was given.
    pub(crate) fn selection(&mut self, verb: &'static str) -> Result<Selection, Refusal> {
        self.selection
            .take()
            .ok_or_else(|| Error::SelectionRequired { verb }.into())
    }
}

/// The value after a valued flag.
pub(crate) fn value_of<'a>(
    rest: &mut &'a [String],
    form: &'static str,
) -> Result<&'a String, Refusal> {
    let (value, tail) = rest.split_first().ok_or(Refusal::Usage { form })?;
    *rest = tail;
    Ok(value)
}

/// Read one selection flag at the head of `rest`, if one is there.
pub(crate) fn selection_flag(
    word: &str,
    rest: &mut &[String],
    chosen: &mut Chosen,
    form: &'static str,
) -> Result<bool, Refusal> {
    if word == grammar::SCOPE.spelling {
        let scope = value_of(rest, form)?.clone();
        chosen.select(Selection::Scope(scope), form)?;
    } else if word == grammar::ONLY.spelling {
        let name = value_of(rest, form)?.clone();
        chosen.select(Selection::Only(vec![name]), form)?;
    } else if word == grammar::ALL_ENTRIES.spelling {
        chosen.select(Selection::All, form)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Settle the reason and record the access, before anything is decrypted.
///
/// For a plan that asks no store; [`settled`] is the one that may.
pub(crate) fn record(
    workspace: &safix_core::Workspace,
    verb: access::Verb,
    reason: Option<String>,
    user: &str,
    plan: &deliver::Plan<'_>,
    command: Option<&str>,
) -> Result<(), Refusal> {
    let names = plan.selected();
    let access = Access::begin(
        workspace,
        verb,
        reason.map(Supplied::flag),
        user,
        &names,
        &crate::Terminal,
    )?;
    access.record(&crate::Terminal, Mode::Named, user, &names, command)?;
    Ok(())
}

/// Start one command with the selected entries in its environment and exit
/// with its status.
pub(crate) fn run_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::RUN.form;
    let mut chosen = Chosen {
        selection: None,
        user: None,
    };
    let mut reason: Option<String> = None;
    let mut inherit_identity = false;
    let mut allow_disk_staging = false;
    let mut masking: Option<Masking> = None;
    let mut set_missing = false;
    let mut fallback = true;
    let mut rest = arguments;
    let command = loop {
        let Some((first, tail)) = rest.split_first() else {
            return Err(Refusal::Usage { form: FORM });
        };
        rest = tail;
        match first.as_str() {
            "--" => break rest,
            word if word == grammar::REASON.spelling => {
                reason = Some(value_of(&mut rest, FORM)?.clone());
            }
            word if selection_flag(word, &mut rest, &mut chosen, FORM)? => {}
            word if word == grammar::INHERIT_IDENTITY.spelling => inherit_identity = true,
            word if word == grammar::ALLOW_DISK_STAGING.spelling => allow_disk_staging = true,
            word if word == grammar::SET_MISSING.spelling => set_missing = true,
            word if word == grammar::NO_FALLBACK.spelling => fallback = false,
            word if word == grammar::REDACT.spelling => ask(&mut masking, Masking::Every)?,
            word if word == grammar::NO_REDACT.spelling => ask(&mut masking, Masking::Off)?,
            flag if flag.starts_with('-') => return Err(Refusal::Usage { form: FORM }),
            user if chosen.user.is_none() => chosen.user = Some(user.to_owned()),
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    };
    let Some((program, program_arguments)) = command.split_first() else {
        return Err(Refusal::Usage { form: FORM });
    };
    let selection = chosen.selection("run")?;
    if set_missing && !stream::stdin_is_a_terminal() {
        return Err(Error::MissingNeedsTerminal.into());
    }
    // As `set --missing` does: what is typed before a prompt appears is not
    // echoed. Released before the command starts, which keeps the terminal.
    let held = set_missing.then(crate::hold_terminal).flatten();

    let workspace = crate::workspace()?;
    let user = match chosen.user {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    let plan = deliver::prepare(&workspace, &user, &selection, fallback)?;
    let mut plan = match settled(
        &workspace,
        plan,
        &Settling {
            verb: access::Verb::Run,
            reason,
            user: &user,
            command: Some(program),
            set_missing,
            judged: false,
        },
    )? {
        Ok(plan) => plan,
        Err(status) => return Ok(crate::abort::exit_code(status)),
    };
    drop(held);
    plan.mask(masking.unwrap_or(Masking::Declared));
    let mut delivery = plan.decrypt(Files::staged(allow_disk_staging))?;
    let redactor = matcher(&mut delivery)?;
    let program_arguments: Vec<OsString> = program_arguments.iter().map(OsString::from).collect();
    let mut child = Child::new(
        OsString::from(program).as_os_str(),
        &program_arguments,
        &delivery,
        inherit_identity,
    );
    if redactor.is_some() {
        child.pipe_output();
    }
    // Announced before the spawn, because the child runs before the spawn
    // returns it, and a signal caught in between is the child's.
    let starting = scratch::delivering();
    let spawned = child.spawn();
    match &spawned {
        Ok(spawned) => starting.started(spawned.id()),
        Err(_) => drop(starting),
    }
    let spawned = match spawned {
        Ok(spawned) => spawned,
        Err(error @ Error::CommandUnavailable { status, .. }) => {
            reporter::report(&error.into());
            return Ok(crate::abort::exit_code(status));
        }
        Err(error) => return Err(error.into()),
    };
    let waited = waited(redactor.as_ref(), spawned);
    drop(redactor);
    drop(delivery);
    let status = waited.map_err(|cause| Error::FileUnreadable {
        path: program.clone(),
        cause,
    })?;
    Ok(crate::abort::exit_code(deliver::exit_status(status)))
}

/// Take `asked` as the run's masking; `--redact` with `--no-redact` is a
/// usage error.
fn ask(masking: &mut Option<Masking>, asked: Masking) -> Result<(), Refusal> {
    if masking.is_some_and(|already| already != asked) {
        return Err(Refusal::Usage {
            form: grammar::RUN.form,
        });
    }
    *masking = Some(asked);
    Ok(())
}

/// The matcher over the values `delivery` masks, which it then drops, or
/// `None` when there is nothing to mask.
fn matcher(delivery: &mut deliver::Delivery) -> Result<Option<Redactor>, Refusal> {
    let redactor = Redactor::new(
        delivery
            .masked
            .iter()
            .map(|(entry, value)| (entry.as_str(), value)),
    )?;
    delivery.masked.clear();
    Ok((!redactor.is_empty()).then_some(redactor))
}

/// Wait for the started command, copying its output through `redactor` when
/// there is one, and announce the end of the delivery.
fn waited(
    redactor: Option<&Redactor>,
    mut spawned: std::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    if let Some(redactor) = redactor {
        redact::wait(redactor, spawned)
    } else {
        let waited = spawned.wait();
        scratch::delivery_done();
        waited
    }
}

/// What [`settled`] needs beside the plan.
struct Settling<'a> {
    verb: access::Verb,
    reason: Option<String>,
    user: &'a str,
    command: Option<&'a str>,
    set_missing: bool,
    /// Whether the caller has judged the plan already.
    judged: bool,
}

/// The plan judged, its undecided entries asked of their stores, and the
/// access recorded; `Err` holds the status of a `--set-missing` write that
/// failed.
///
/// An entry no store could supply is refused before one is opened, and the reason
/// is settled before one is asked. The record is written once the stores have
/// answered, because it names them, and before any value is delivered. Under
/// `--set-missing` the stores are asked first, so that only an entry none of
/// them holds is prompted for.
fn settled<'w>(
    workspace: &'w safix_core::Workspace,
    mut plan: deliver::Plan<'w>,
    settling: &Settling<'_>,
) -> Result<Result<deliver::Plan<'w>, i32>, Refusal> {
    let undecided = !plan.pending()?.is_empty();
    let judged_first = !(settling.judged || (undecided && settling.set_missing));
    if judged_first
        && let Err(status) = judged(workspace, &mut plan, settling)?
    {
        return Ok(Err(status));
    }
    let names: Vec<String> = plan.selected().into_iter().map(str::to_owned).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let access = Access::begin(
        workspace,
        settling.verb,
        settling.reason.clone().map(Supplied::flag),
        settling.user,
        &names,
        &crate::Terminal,
    )?;
    if undecided {
        plan.ask(&crate::Terminal, &mut crate::prompt::Prompted)?;
        if let Err(status) = judged(workspace, &mut plan, settling)? {
            return Ok(Err(status));
        }
    }
    access.record_answered(
        &crate::Terminal,
        settling.user,
        &names,
        settling.command,
        plan.answered(),
    )?;
    Ok(Ok(plan))
}

/// Judge the plan, asking for the values it is missing when `--set-missing`
/// says to; `Err` holds the status of a set that failed.
fn judged(
    workspace: &safix_core::Workspace,
    plan: &mut deliver::Plan<'_>,
    settling: &Settling<'_>,
) -> Result<Result<(), i32>, Refusal> {
    match plan.judge() {
        Err(Error::ValueMissing {
            to_set,
            to_generate,
            ..
        }) if settling.set_missing && to_generate.is_empty() => {
            let status = set::run_missing_among(
                workspace,
                &crate::Terminal,
                &mut crate::prompt::Prompted,
                settling.user,
                Some(&to_set),
            )?;
            if status != 0 {
                return Ok(Err(status));
            }
            plan.judge()?;
            Ok(Ok(()))
        }
        judged => Ok(Ok(judged?)),
    }
}

/// Print the selected entries in one format.
pub(crate) fn env_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::ENV.form;
    let mut chosen = Chosen {
        selection: None,
        user: None,
    };
    let mut reason: Option<String> = None;
    let mut format: Option<Format> = None;
    let mut allow_terminal = false;
    let mut fallback = true;
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        rest = tail;
        match first.as_str() {
            word if selection_flag(word, &mut rest, &mut chosen, FORM)? => {}
            word if word == grammar::FORMAT.spelling => {
                let named = value_of(&mut rest, FORM)?;
                if format.is_some() {
                    return Err(Refusal::Usage { form: FORM });
                }
                format = Some(Format::named(named).ok_or(Refusal::Usage { form: FORM })?);
            }
            word if word == grammar::ALLOW_TERMINAL.spelling => allow_terminal = true,
            word if word == grammar::NO_FALLBACK.spelling => fallback = false,
            word if word == grammar::REASON.spelling => {
                reason = Some(value_of(&mut rest, FORM)?.clone());
            }
            flag if flag.starts_with('-') => return Err(Refusal::Usage { form: FORM }),
            user if chosen.user.is_none() => chosen.user = Some(user.to_owned()),
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    }
    let format = format.ok_or(Refusal::Usage { form: FORM })?;
    let selection = chosen.selection("env")?;
    if !allow_terminal && std::io::stdout().is_terminal() {
        return Err(Error::EnvToTerminal.into());
    }
    let runner = match format {
        Format::Gha => Some(deliver::format::runner_file()?),
        _ => None,
    };

    let workspace = crate::workspace()?;
    let user = match chosen.user {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    let mut plan = deliver::prepare(&workspace, &user, &selection, fallback)?;
    plan.judge()?;
    deliver::format::check_variables(format, plan.variables())?;
    if let Some(entry) = plan.file_shaped().first() {
        return Err(Error::PathNotDeliverable {
            entry: (*entry).to_owned(),
        }
        .into());
    }
    let plan = match settled(
        &workspace,
        plan,
        &Settling {
            verb: access::Verb::Env,
            reason,
            user: &user,
            command: None,
            set_missing: false,
            judged: true,
        },
    )? {
        Ok(plan) => plan,
        Err(status) => return Ok(crate::abort::exit_code(status)),
    };
    let delivery = plan.decrypt(Files::Refused)?;
    deliver::format::write(
        format,
        &delivery,
        &mut crate::output::Stdout,
        runner.as_deref(),
    )?;
    Ok(ExitCode::SUCCESS)
}
