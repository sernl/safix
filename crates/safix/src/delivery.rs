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

use crate::grammar;
use crate::reporter::{self, Refusal};

/// What the selection flags and the user slot said.
struct Chosen {
    selection: Option<Selection>,
    user: Option<String>,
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
    fn selection(&mut self, verb: &'static str) -> Result<Selection, Refusal> {
        self.selection
            .take()
            .ok_or_else(|| Error::SelectionRequired { verb }.into())
    }
}

/// The value after a valued flag.
fn value_of<'a>(rest: &mut &'a [String], form: &'static str) -> Result<&'a String, Refusal> {
    let (value, tail) = rest.split_first().ok_or(Refusal::Usage { form })?;
    *rest = tail;
    Ok(value)
}

/// Read one selection flag at the head of `rest`, if one is there.
fn selection_flag(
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
fn record(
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
            word if word == grammar::REDACT.spelling || word == grammar::NO_REDACT.spelling => {
                let asked = if word == grammar::REDACT.spelling {
                    Masking::Every
                } else {
                    Masking::Off
                };
                if masking.is_some_and(|already| already != asked) {
                    return Err(Refusal::Usage { form: FORM });
                }
                masking = Some(asked);
            }
            flag if flag.starts_with('-') => return Err(Refusal::Usage { form: FORM }),
            user if chosen.user.is_none() => chosen.user = Some(user.to_owned()),
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    };
    let Some((program, program_arguments)) = command.split_first() else {
        return Err(Refusal::Usage { form: FORM });
    };
    let selection = chosen.selection("run")?;

    let workspace = crate::workspace()?;
    let user = match chosen.user {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    let mut plan = deliver::plan(&workspace, &user, &selection)?;
    plan.mask(masking.unwrap_or(Masking::Declared));
    record(
        &workspace,
        access::Verb::Run,
        reason,
        &user,
        &plan,
        Some(program),
    )?;
    let mut delivery = plan.decrypt(Files::staged(allow_disk_staging))?;
    let redactor = Redactor::new(
        delivery
            .masked
            .iter()
            .map(|(entry, value)| (entry.as_str(), value)),
    )?;
    delivery.masked.clear();
    let redactor = (!redactor.is_empty()).then_some(redactor);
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
    let mut spawned = match spawned {
        Ok(spawned) => spawned,
        Err(error @ Error::CommandUnavailable { status, .. }) => {
            reporter::report(&error.into());
            return Ok(crate::abort::exit_code(status));
        }
        Err(error) => return Err(error.into()),
    };
    let waited = match &redactor {
        Some(redactor) => redact::wait(redactor, spawned),
        None => {
            let waited = spawned.wait();
            scratch::delivery_done();
            waited
        }
    };
    drop(redactor);
    drop(delivery);
    let status = waited.map_err(|cause| Error::FileUnreadable {
        path: program.clone(),
        cause,
    })?;
    Ok(crate::abort::exit_code(deliver::exit_status(status)))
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
    let plan = deliver::plan(&workspace, &user, &selection)?;
    deliver::format::check_variables(format, plan.variables())?;
    if let Some(entry) = plan.file_shaped().first() {
        return Err(Error::PathNotDeliverable {
            entry: (*entry).to_owned(),
        }
        .into());
    }
    record(&workspace, access::Verb::Env, reason, &user, &plan, None)?;
    let delivery = plan.decrypt(Files::Refused)?;
    deliver::format::write(
        format,
        &delivery,
        &mut crate::output::Stdout,
        runner.as_deref(),
    )?;
    Ok(ExitCode::SUCCESS)
}
