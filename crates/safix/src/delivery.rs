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
use safix_core::deliver::{self, Child, Files, Masking, Missing, Selection, format::Format};
use safix_core::generate::{self, Interaction as _};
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
/// For a plan that asks neither a store nor a person; `settled` is the one
/// that may.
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
    let mut missing: Option<Missing> = None;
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
            word if word == grammar::SET_MISSING.spelling => either(&mut missing, Missing::Set)?,
            word if word == grammar::ASK_MISSING.spelling => either(&mut missing, Missing::Ask)?,
            word if word == grammar::NO_FALLBACK.spelling => fallback = false,
            word if word == grammar::REDACT.spelling => either(&mut masking, Masking::Every)?,
            word if word == grammar::NO_REDACT.spelling => either(&mut masking, Masking::Off)?,
            flag if flag.starts_with('-') => return Err(Refusal::Usage { form: FORM }),
            user if chosen.user.is_none() => chosen.user = Some(user.to_owned()),
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    };
    let Some((program, program_arguments)) = command.split_first() else {
        return Err(Refusal::Usage { form: FORM });
    };
    let selection = chosen.selection("run")?;
    if missing == Some(Missing::Set) && !stream::stdin_is_a_terminal() {
        return Err(Error::MissingNeedsTerminal.into());
    }
    // As `set --missing` does: what is typed before a prompt appears is not
    // echoed. Released before the command starts, which keeps the terminal.
    let mut held = missing.and_then(|_| crate::hold_terminal());

    let workspace = crate::workspace()?;
    let user = match chosen.user {
        Some(user) => user,
        None => workspace.default_user()?,
    };
    let missing = missing.unwrap_or(Missing::Declared);
    let mut plan = deliver::prepare(&workspace, &user, &selection, Some(missing), fallback)?;
    plan.judge()?;
    let settling = Settling {
        workspace: &workspace,
        verb: access::Verb::Run,
        user: &user,
        command: Some(program),
        missing: Some(missing),
        allow_disk_staging,
    };
    if let Err(status) = settling.settled(&mut plan, reason, &mut held)? {
        return Ok(crate::abort::exit_code(status));
    }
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
    let spawned = match start(child)? {
        Ok(spawned) => spawned,
        Err(status) => return Ok(crate::abort::exit_code(status)),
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

/// Start the command, or give the status to exit with when it cannot be.
fn start(child: Child) -> Result<Result<std::process::Child, i32>, Refusal> {
    // Announced before the spawn, because the child runs before the spawn
    // returns it, and a signal caught in between is the child's.
    let quiet = scratch::quiet();
    if let Some(status) = scratch::interrupted() {
        return Ok(Err(status));
    }
    let starting = scratch::delivering();
    drop(quiet);
    crate::core_limit(true);
    let spawned = child.spawn();
    crate::core_limit(false);
    match spawned {
        Ok(spawned) => {
            starting.started(spawned.id());
            Ok(Ok(spawned))
        }
        Err(error) => {
            drop(starting);
            let Error::CommandUnavailable { status, .. } = error else {
                return Err(error.into());
            };
            reporter::report(&error.into());
            Ok(Err(status))
        }
    }
}

/// Take `said` as the run's answer to a question two flags answer; both
/// flags together, as `--redact` with `--no-redact`, are a usage error.
fn either<T: Copy + PartialEq>(answer: &mut Option<T>, said: T) -> Result<(), Refusal> {
    if answer.is_some_and(|already| already != said) {
        return Err(Refusal::Usage {
            form: grammar::RUN.form,
        });
    }
    *answer = Some(said);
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

/// What [`Settling::settled`] needs beside the plan.
struct Settling<'a> {
    workspace: &'a safix_core::Workspace,
    verb: access::Verb,
    user: &'a str,
    command: Option<&'a str>,
    /// What a run does about a missing value; `None` for a verb that asks
    /// nobody.
    missing: Option<Missing>,
    allow_disk_staging: bool,
}

impl Settling<'_> {
    /// Supply what a judged plan is missing and record the access; `Err` holds
    /// the status of a value that could not be stored.
    ///
    /// A run certain to ask is refused for want of a terminal first. The reason
    /// comes before every store and every question, so a run refused for want
    /// of one has contacted nobody and thrown no answer away. The stores come
    /// before the operator, who is asked only for what none of them holds, and
    /// answers that are stored before those that are not, because storing one
    /// may fail. The record names both sources, so it follows them, and
    /// precedes every decryption.
    fn settled(
        &self,
        plan: &mut deliver::Plan<'_>,
        reason: Option<String>,
        held: &mut Option<crate::tty::Hold>,
    ) -> Result<Result<(), i32>, Refusal> {
        self.refuse_without_a_terminal(plan)?;
        let names: Vec<String> = plan.selected().into_iter().map(str::to_owned).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let access = Access::begin(
            self.workspace,
            self.verb,
            reason.map(Supplied::flag),
            self.user,
            &names,
            &crate::Terminal,
        )?;
        if !plan.pending()?.is_empty() {
            plan.ask_stores(&crate::Terminal, &mut crate::prompt::Prompted)?;
            plan.judge()?;
            self.refuse_without_a_terminal(plan)?;
        }
        let asked = match self.asked(plan, held)? {
            Ok(asked) => asked,
            Err(status) => return Ok(Err(status)),
        };
        access.record_supplied(
            &crate::Terminal,
            self.user,
            &names,
            self.command,
            plan.answered(),
            asked,
        )?;
        Ok(Ok(()))
    }

    /// Refuse a plan with something to ask for and no terminal to ask on,
    /// naming every such entry.
    fn refuse_without_a_terminal(&self, plan: &deliver::Plan<'_>) -> Result<(), Refusal> {
        let mut entries = plan.to_store().to_vec();
        entries.extend(plan.asks()?.into_iter().map(str::to_owned));
        let answered_on_stdin = self.missing == Some(Missing::Set) && stream::stdin_is_a_terminal();
        if entries.is_empty() || answered_on_stdin || crate::prompt::terminal_reachable() {
            return Ok(());
        }
        Err(Error::PromptNeedsTerminal { entries }.into())
    }

    /// Ask for every value the plan is still missing, first those that are
    /// stored, and return the entries whose answers are kept nowhere.
    fn asked(
        &self,
        plan: &mut deliver::Plan<'_>,
        held: &mut Option<crate::tty::Hold>,
    ) -> Result<Result<Vec<String>, i32>, Refusal> {
        if plan.to_store().is_empty() && plan.asks()?.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        if held.is_none() {
            // Whatever standard input is: a pipe there is the command's, and
            // the questions are read from the terminal.
            *held = crate::tty::hold();
        }
        if !plan.to_store().is_empty() {
            if let Err(status) = self.stored(plan)? {
                return Ok(Err(status));
            }
            plan.judge()?;
            if !plan.to_store().is_empty() {
                return Err(plan.still_missing().into());
            }
        }
        if plan.asks()?.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        crate::output::errln!(
            "safix: what is typed here goes to {} alone; nothing keeps it.",
            self.command.unwrap_or(self.verb.as_str())
        );
        Ok(Ok(plan.answer(&mut |question| {
            crate::prompt::Prompted.prompt(question.kind, question.entry, question.description)
        })?))
    }

    /// Ask for every entry the plan has to store, and store and commit it.
    fn stored(&self, plan: &deliver::Plan<'_>) -> Result<Result<(), i32>, Refusal> {
        let minted = |entry: &String| plan.minted_by_asking(entry).is_some();
        for group in plan
            .to_store()
            .chunk_by(|one, next| !minted(one) && !minted(next))
        {
            let status = match group {
                [entry] if minted(entry) => match generate::run(
                    self.workspace,
                    &crate::Terminal,
                    &mut crate::prompt::Prompted,
                    self.user,
                    generate::Select::Name(plan.minted_by_asking(entry).unwrap_or(entry)),
                    generate::Options {
                        allow_disk_staging: self.allow_disk_staging,
                        ..generate::Options::default()
                    },
                ) {
                    // Left without a value, as an empty answer to `set` leaves
                    // one.
                    Err(Error::PromptUnanswered { .. }) => break,
                    ran => ran?,
                },
                entries => set::run_missing_among(
                    self.workspace,
                    &crate::Terminal,
                    &mut crate::prompt::Prompted,
                    self.user,
                    Some(entries),
                )?,
            };
            if status != 0 {
                return Ok(Err(status));
            }
        }
        Ok(Ok(()))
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
    let mut plan = deliver::prepare(&workspace, &user, &selection, None, fallback)?;
    plan.judge()?;
    if !plan.passed_over().is_empty() {
        crate::output::errln!(
            "safix: left out, because each is asked for by safix run or made from what is, and \
             nothing keeps it: {}",
            plan.passed_over().join(", ")
        );
    }
    deliver::format::check_variables(format, plan.variables())?;
    if let Some(entry) = plan.file_shaped().first() {
        return Err(Error::PathNotDeliverable {
            entry: (*entry).to_owned(),
        }
        .into());
    }
    let settling = Settling {
        workspace: &workspace,
        verb: access::Verb::Env,
        user: &user,
        command: None,
        missing: None,
        allow_disk_staging: false,
    };
    if let Err(status) = settling.settled(&mut plan, reason, &mut None)? {
        return Ok(crate::abort::exit_code(status));
    }
    let delivery = plan.decrypt(Files::Refused)?;
    deliver::format::write(
        format,
        &delivery,
        &mut crate::output::Stdout,
        runner.as_deref(),
    )?;
    Ok(ExitCode::SUCCESS)
}
