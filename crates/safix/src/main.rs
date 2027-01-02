#![forbid(unsafe_code)]
// Every write to either stream goes through `output`, which ends the run
// cleanly when the stream is gone; the `print!` family panics instead.
#![deny(clippy::print_stdout, clippy::print_stderr)]

//! The safix command.
//!
//! This binary is the thin edge of [`safix_core`]: argument parsing, operator
//! interaction, and the rendering of refusals. No decision about custody,
//! drift, ordering or writing is made here.
//!
//! # What this binary does
//!
//! Every subcommand this binary implements: the read paths `list`, `get`,
//! `check` and `audit`; the write paths `set`, `edit` and `fix`; the generator
//! graph behind `generate`; `sync`, converging the clan bridge and the
//! password-database mirror; the three that touch custody itself, `keygen`,
//! `adduser` and `enroll`; `group`, for editing a group's declared
//! membership; and `upload`, seeding a machine's own host identity before its
//! first activation.
//! What each subcommand does is asserted against literals by
//! `crates/safix/tests/`, driven per mode from `modules/flake/checks/cli.nix`;
//! the earliest of them were also compared against the retired shell runtime
//! by a differential harness before that runtime was deleted, and
//! `CHANGELOG.md` records that retirement and what the comparison never
//! covered.
//!
//! # Exit codes
//!
//! Zero on success and one on a refusal. For `get`, `set` and `fix`, whatever
//! sops exited with when sops is what refused: sops's own standard error has
//! already said why, so nothing of ours is printed over it, and the retired
//! shell runtime let sops's status be the command's on all three as well.
//!
//! git is the exception to that, and deliberately: a git that refuses is a
//! refusal like any other here — exit 1, and a line naming the command that
//! refused — where the shell runtime, running under `set -e`, exited with git's
//! own status and said nothing of its own. git's message names a lock file or a
//! hook rather than the subcommand safix ran, so the line is what makes the
//! failure actionable. `CHANGELOG.md` records that divergence as a decision.
//!
//! An interrupted run exits 130 and a terminated one 143, having swept up
//! whatever it had written but not yet moved into place; see [`abort`].

mod abort;
mod access_log;
mod add;
#[cfg(test)]
mod compatibility;
mod complete;
mod credential;
mod delivery;
mod grammar;
mod hosts;
mod json;
mod merge;
mod onboarding;
mod output;
mod picker;
mod prompt;
mod render;
mod reporter;
mod scheduled;
mod stream;
mod table;
mod tty;
mod usage;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{LazyLock, OnceLock};

use safix_core::access::{self, Access, Supplied};
use safix_core::deliver::fallback;
use safix_core::signing::Scope;
use safix_core::{
    Error, Progress, Workspace, adduser, audit, bridge, check, edit, enroll, fix, generate, group,
    install, keygen, model::Direction, nix::Nix, rotate, set, sync, upload,
};

use reporter::Refusal;

/// Where a run's commentary and a subprocess's output go.
///
/// The commentary is standard error, which is where the shell runtime puts it:
/// standard output is `get`'s value and `list`'s table, and a progress line
/// mixed into either would break a pipeline.
struct Terminal;

impl Progress for Terminal {
    fn write(&self, text: &str) {
        crate::output::err!("{text}");
    }

    fn write_output(&self, bytes: &[u8]) {
        if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            output::out!("{}", String::from_utf8_lossy(bytes));
            return;
        }
        let mut out = output::Stdout;
        let _ = out.write_all(bytes);
        let _ = out.flush();
    }
}

/// The hard limit is the caller's throughout. Only the operator's own program
/// under `run` inherits the original soft limit.
static CORE_LIMIT: LazyLock<rustix::process::Rlimit> =
    LazyLock::new(|| rustix::process::getrlimit(rustix::process::Resource::Core));

fn core_limit(restore: bool) {
    use rustix::process::{Resource, setrlimit};

    let mut limit = *CORE_LIMIT;
    if limit.current == Some(0) {
        return;
    }
    if !restore {
        limit.current = Some(0);
    }
    if let Err(cause) = setrlimit(Resource::Core, limit) {
        let action = if restore { "restore" } else { "disable" };
        output::err!("safix: warning: could not {action} core dumps: {cause}\n");
    }
}

fn main() -> ExitCode {
    core_limit(false);
    if let Some(status) = card_session() {
        return ExitCode::from(status);
    }
    abort::catch_signals();
    safix_core::passphrase::install(Box::new(prompt::IdentityPassphrase));
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == [credential::CARGO_PLUGIN] {
        return credential::cargo_plugin();
    }
    if invoked_as(credential::TERRAFORM_HELPER) {
        arguments.splice(0..0, ["credential".to_owned(), "terraform".to_owned()]);
    }
    match run(&arguments) {
        Ok(code) => code,
        Err(refusal) => {
            // A run that received an interrupting signal ends with that
            // signal's status, whatever its own thread concluded: a keyboard
            // interrupt kills the subprocess the run was waiting on as well,
            // and the refusal that follows is the signal's doing rather than a
            // failure to report.
            if let Some(status) = safix_core::scratch::interrupted() {
                safix_core::scratch::interrupt(status);
                safix_core::scratch::cleanup();
                return abort::exit_code(status);
            }
            reporter::report(&refusal);
            if json::requested() {
                json::emit(&json::RefusalDocument::of(&refusal));
            }
            ExitCode::from(1)
        }
    }
}

/// Whether this executable was started under `name`, as a link of that name.
fn invoked_as(name: &str) -> bool {
    std::env::args_os()
        .next()
        .map(std::path::PathBuf::from)
        .is_some_and(|invoked| invoked.file_name() == Some(std::ffi::OsStr::new(name)))
}

/// The internal `__card-session` entry point, before anything else runs.
///
/// Reached by argument rather than environment, so it is visible in a process
/// listing and ends at the exec, instead of being inherited by every later
/// `safix` the card tool might start. It does nothing but lead the card tool's
/// session: no signal handling, no declaration, no log, no staging.
fn card_session() -> Option<u8> {
    let mut words = std::env::args_os().skip(1);
    if words.next()? != grammar::CARD_SESSION {
        return None;
    }
    Some(safix_core::enroll::pty::lead_session(
        &words.collect::<Vec<_>>(),
    ))
}

/// This executable as the leader of each card tool's session, or `None` when
/// it cannot name itself — which refuses the card drives rather than running
/// them in the operator's session.
fn card_session_leader() -> Option<safix_core::enroll::pty::SessionLeader> {
    std::env::current_exe()
        .ok()
        .map(safix_core::enroll::pty::SessionLeader::safix)
}

/// One subcommand: the word that selects it, the text `-h` prints for it, and
/// what it runs.
///
/// One table rather than three lists. Dispatch reads it, `-h` reads it, and the
/// refusal for a word that is in none of it names what is in it — so a
/// subcommand cannot be dispatchable and absent from the refusal, or listed in
/// the refusal and unreachable, which is exactly the pair that had drifted:
/// `edit` shipped, dispatched, and was missing from the sentence telling an
/// operator what they could have typed.
struct Verb {
    /// The word that selects it, its usage form and its flags and slots.
    grammar: &'static grammar::Grammar,
    /// What `safix <name> -h` prints.
    help: &'static str,
    /// What it does with the arguments after its own name.
    run: fn(&[String]) -> Result<ExitCode, Refusal>,
}

/// Every subcommand, in the order the unknown-command refusal lists them.
const VERBS: &[Verb] = &[
    Verb {
        grammar: &grammar::INIT,
        help: usage::INIT,
        run: onboarding::init_command,
    },
    Verb {
        grammar: &grammar::ADD,
        help: usage::ADD,
        run: add::command,
    },
    Verb {
        grammar: &grammar::SET,
        help: usage::SET,
        run: set_command,
    },
    Verb {
        grammar: &grammar::IMPORT,
        help: usage::IMPORT,
        run: onboarding::import_command,
    },
    Verb {
        grammar: &grammar::EDIT,
        help: usage::EDIT,
        run: edit_command,
    },
    Verb {
        grammar: &grammar::GET,
        help: usage::GET,
        run: get,
    },
    Verb {
        grammar: &grammar::VIEW,
        help: usage::VIEW,
        run: view_command,
    },
    Verb {
        grammar: &grammar::RUN,
        help: usage::RUN,
        run: delivery::run_command,
    },
    Verb {
        grammar: &grammar::ENV,
        help: usage::ENV,
        run: delivery::env_command,
    },
    Verb {
        grammar: &grammar::CREDENTIAL,
        help: usage::CREDENTIAL,
        run: credential::command,
    },
    Verb {
        grammar: &grammar::LIST,
        help: usage::LIST,
        run: list,
    },
    Verb {
        grammar: &grammar::LOG,
        help: usage::LOG,
        run: access_log::command,
    },
    Verb {
        grammar: &grammar::GENERATE,
        help: usage::GENERATE,
        run: generate_command,
    },
    Verb {
        grammar: &grammar::CHECK,
        help: usage::CHECK,
        run: check_command,
    },
    Verb {
        grammar: &grammar::SIGN,
        help: usage::SIGN,
        run: sign_command,
    },
    Verb {
        grammar: &grammar::TRUST,
        help: usage::TRUST,
        run: trust_command,
    },
    Verb {
        grammar: &grammar::FIX,
        help: usage::FIX,
        run: fix_command,
    },
    Verb {
        grammar: &grammar::MERGE,
        help: usage::MERGE,
        run: merge::command,
    },
    Verb {
        grammar: &grammar::PRUNE,
        help: usage::PRUNE,
        run: prune_command,
    },
    Verb {
        grammar: &grammar::AUDIT,
        help: usage::AUDIT,
        run: audit_command,
    },
    Verb {
        grammar: &grammar::SYNC,
        help: usage::SYNC,
        run: sync_command,
    },
    Verb {
        grammar: &grammar::KEYGEN,
        help: usage::KEYGEN,
        run: keygen_command,
    },
    Verb {
        grammar: &grammar::MIGRATE,
        help: usage::MIGRATE,
        run: migrate_command,
    },
    Verb {
        grammar: &grammar::IDENTITY_VERB,
        help: usage::IDENTITY,
        run: identity_command,
    },
    Verb {
        grammar: &grammar::ADDUSER,
        help: usage::ADDUSER,
        run: adduser_command,
    },
    Verb {
        grammar: &grammar::REMOVEUSER,
        help: usage::REMOVEUSER,
        run: removeuser_command,
    },
    Verb {
        grammar: &grammar::ENROLL,
        help: usage::ENROLL,
        run: enroll_command,
    },
    Verb {
        grammar: &grammar::GROUP,
        help: usage::GROUP,
        run: group_command,
    },
    Verb {
        grammar: &grammar::ROTATE,
        help: usage::ROTATE,
        run: rotate_command,
    },
    Verb {
        grammar: &grammar::ROTATION,
        help: usage::ROTATION,
        run: rotation_command,
    },
    Verb {
        grammar: &grammar::UPLOAD,
        help: usage::UPLOAD,
        run: upload_command,
    },
    Verb {
        grammar: &grammar::BUNDLE,
        help: usage::BUNDLE,
        run: hosts::bundle,
    },
    Verb {
        grammar: &grammar::DEPLOY,
        help: usage::DEPLOY,
        run: hosts::deploy,
    },
    Verb {
        grammar: &grammar::HOST_VERB,
        help: usage::HOST,
        run: hosts::host,
    },
    Verb {
        grammar: &grammar::COMPLETIONS,
        help: usage::COMPLETIONS,
        run: completions_command,
    },
    Verb {
        grammar: &grammar::SCHEMA,
        help: usage::SCHEMA,
        run: schema_command,
    },
    // Last, and not interleaved with the verbs above them: `VERBS`' order is
    // the operator-facing lifecycle order, and bare `provider` and `install` are
    // the machine-facing verbs in the table — secretspec starts the first and an
    // activation script runs the second, and a person types neither. Placing
    // them at the end states that, where a position among the others would claim
    // they are among them.
    Verb {
        grammar: &grammar::PROVIDER,
        help: usage::PROVIDER,
        run: provider_command,
    },
    Verb {
        grammar: &grammar::INSTALL,
        help: usage::INSTALL,
        run: install_command,
    },
];

/// The subcommand this word selects, if it selects one.
fn verb(name: &str) -> Option<&'static Verb> {
    VERBS.iter().find(|verb| verb.grammar.name == name)
}

/// Every subcommand, as the unknown-subcommand refusal names them.
///
/// Derived from [`VERBS`], so the refusal names every supported subcommand.
pub(crate) fn expected_verbs() -> String {
    let names: Vec<&str> = VERBS.iter().map(|verb| verb.grammar.name).collect();
    match names.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// A hint must not evaluate a checkout, invoke its tools or read a key.
fn next_step(nix: &Nix) -> Result<&'static str, Refusal> {
    let here = std::env::current_dir().map_err(|_| Error::NotInsideRepository)?;
    let named = std::env::var_os("SAFIX_REPO_ROOT")
        .filter(|root| !root.is_empty())
        .map(PathBuf::from);
    let mut project = nix.entry().is_some();
    let start = named.as_deref().unwrap_or(&here);
    for directory in start.ancestors() {
        project |= directory.join("safix.toml").is_file();
        if named.is_some() || directory.join(".git").exists() {
            if !project && !directory.join("flake.nix").is_file() {
                return Ok("Start a project here with safix init.");
            }
            let identities = safix_core::ciphertext::Identities::from_environment()?;
            if !identities.age_key_file.is_some_and(|path| path.is_file())
                && !identities
                    .age_ssh_key_paths
                    .iter()
                    .any(|path| path.is_file())
                && !identities.gnupg_home.is_some_and(|path| path.is_dir())
                && !["SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD"]
                    .iter()
                    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
            {
                return Ok(
                    "No key found: restore your identity or run safix keygen --kind age and ask a holder to add your public recipient.",
                );
            }
            return Ok("Run safix list to see the secret names in this project.");
        }
    }
    Ok("Run git init to start a project here, or change to your project's Git directory.")
}

fn run(arguments: &[String]) -> Result<ExitCode, Refusal> {
    if let [verb, mode, base, ours, theirs, path] = arguments
        && verb == grammar::MERGE.name
        && mode == grammar::DRIVER.spelling
    {
        safix_core::merge::drive(base.as_ref(), ours.as_ref(), theirs.as_ref(), path)?;
        return Ok(ExitCode::SUCCESS);
    }
    // Recorded before anything can refuse, so a refusal of a `--json` command
    // line, a usage error included, is still a document.
    json::record(
        arguments
            .iter()
            .any(|argument| argument.as_str() == grammar::JSON.spelling),
    );
    // Ahead of the global options and the help scan: the words after
    // `--candidates` are the operator's line, `-h` and `--entry` included, and
    // are what is being completed rather than instructions to this run.
    if let [subcommand, flag, words @ ..] = arguments
        && *subcommand == grammar::COMPLETIONS.name
        && *flag == grammar::CANDIDATES.spelling
    {
        let line = match words {
            [separator, line @ ..] if separator == "--" => line,
            line => line,
        };
        complete::candidates(line);
        return Ok(ExitCode::SUCCESS);
    }

    let (nix, profile, arguments) = parse_globals(arguments)?;
    let Some((subcommand, rest)) = arguments.split_first() else {
        crate::output::err!("{}\n", next_step(&nix)?);
        return Ok(ExitCode::from(1));
    };
    let _ = NIX.set(nix);
    let _ = PROFILE.set(profile);

    if let Some(text) = help_requested(subcommand, rest) {
        crate::output::out!("{text}");
        return Ok(ExitCode::SUCCESS);
    }

    match subcommand.as_str() {
        word if word == grammar::HELP_SHORT.spelling
            || word == grammar::HELP.spelling
            || word == "help" =>
        {
            crate::output::out!("{}", usage::SCAFFOLD);
            return Ok(ExitCode::SUCCESS);
        }
        word if word == grammar::VERSION.spelling => {
            crate::output::outln!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }

    let Some(verb) = verb(subcommand) else {
        return Err(Refusal::UnknownSubcommand {
            subcommand: subcommand.clone(),
        });
    };
    let _ = COMMAND.set(subcommand.clone());
    let _ = UNATTENDED.set(
        subcommand == "check"
            || (subcommand == "rotate" && rest.iter().any(|s| s == grammar::DUE.spelling)),
    );
    let _ = VERIFY.set(match subcommand.as_str() {
        "prune" => Scope::Prune,
        "check" | "fix" | "enroll" | "removeuser" => Scope::All,
        _ => Scope::OnDemand,
    });
    if !json::requested() {
        return (verb.run)(rest);
    }
    // A verb with no report refuses the flag before it reads anything, and a
    // verb with one never sees it: it is the sink's business, not the parser's.
    if !verb
        .grammar
        .forms
        .iter()
        .any(|form| form.flags.contains(&grammar::JSON))
    {
        return Err(Refusal::Usage {
            form: verb.grammar.form,
        });
    }
    let kept: Vec<String> = rest
        .iter()
        .filter(|argument| argument.as_str() != grammar::JSON.spelling)
        .cloned()
        .collect();
    (verb.run)(&kept)
}

/// The nix driver `--entry`, `SAFIX_ENTRY`, `--nixpkgs` and `SAFIX_NIXPKGS`
/// build, and the arguments after the leading global options.
///
/// Read as a prefix rather than scanned for throughout, because these options
/// change how every subcommand evaluates and are not a subcommand's own
/// concern: `safix --entry ./entry.nix list alice` reads naturally where
/// `safix list --entry ./entry.nix alice` would leave `list` guessing whether
/// `--entry` is its own flag. `--entry` overrides `SAFIX_ENTRY` and
/// `--nixpkgs` overrides `SAFIX_NIXPKGS`: [`Nix::from_environment`] reads the
/// environment first, and the builders below apply on top of it only when the
/// flag was actually given.
fn parse_globals(arguments: &[String]) -> Result<(Nix, Option<String>, &[String]), Refusal> {
    let mut nix = Nix::from_environment();
    let mut profile = None;
    let mut rest = arguments;
    loop {
        match rest {
            [option, tail @ ..] if option == grammar::ALLOW_OLDER.spelling => {
                let _ = ALLOW_OLDER.set(true);
                rest = tail;
            }
            [option, tail @ ..] if option == grammar::ACCEPT_RECIPIENTS.spelling => {
                let _ = ACCEPT_RECIPIENTS.set(true);
                rest = tail;
            }
            [option, value, tail @ ..] if option == grammar::PROFILE.spelling => {
                profile = Some(value.clone());
                rest = tail;
            }
            [option, value, tail @ ..] if option == grammar::ENTRY.spelling => {
                nix = nix.with_entry(PathBuf::from(value));
                rest = tail;
            }
            [option, value, tail @ ..] if option == grammar::NIXPKGS.spelling => {
                nix = nix.with_nixpkgs(value.clone());
                rest = tail;
            }
            [option]
                if option == grammar::ENTRY.spelling
                    || option == grammar::NIXPKGS.spelling
                    || option == grammar::PROFILE.spelling =>
            {
                return Err(Refusal::OptionNeedsValue {
                    option: option.clone(),
                });
            }
            _ => return Ok((nix, profile, rest)),
        }
    }
}

/// Read the leading global options of `arguments` as [`run`] does, for a
/// command line that arrives other than in the argument vector, and return the
/// words after them.
fn apply_globals(arguments: &[String]) -> Result<&[String], Refusal> {
    let (nix, profile, rest) = parse_globals(arguments)?;
    let _ = NIX.set(nix);
    let _ = PROFILE.set(profile);
    Ok(rest)
}

/// The nix driver [`parse_globals`] built in [`run`], read by every
/// subcommand through [`workspace`] rather than each rebuilding its own.
static NIX: OnceLock<Nix> = OnceLock::new();

/// The profile `--profile` selected, read by [`workspace`] over whatever
/// `SAFIX_PROFILE` selected.
static PROFILE: OnceLock<Option<String>> = OnceLock::new();
static ALLOW_OLDER: OnceLock<bool> = OnceLock::new();
static ACCEPT_RECIPIENTS: OnceLock<bool> = OnceLock::new();
static COMMAND: OnceLock<String> = OnceLock::new();
static UNATTENDED: OnceLock<bool> = OnceLock::new();
static VERIFY: OnceLock<Scope> = OnceLock::new();

/// The workspace `--entry`, `SAFIX_ENTRY`, `--nixpkgs` and `SAFIX_NIXPKGS`
/// name, in place of [`Workspace::discover`]'s environment-only form.
///
/// Every subcommand function calls this rather than [`Workspace::discover`]
/// directly, so `--entry`'s precedence over `SAFIX_ENTRY` is applied
/// uniformly rather than by each subcommand remembering to read it.
fn workspace() -> Result<Workspace, Refusal> {
    discover(false)
}

fn discover(rotating: bool) -> Result<Workspace, Refusal> {
    static NOTICE: std::sync::Once = std::sync::Once::new();
    let nix = NIX.get().cloned().unwrap_or_default();
    let options = safix_core::signing::Options {
        allow_older: ALLOW_OLDER.get().is_some(),
        accept_recipients: ACCEPT_RECIPIENTS.get().is_some(),
        unattended: UNATTENDED.get().copied().unwrap_or_default(),
        scope: VERIFY.get().copied().unwrap_or_default(),
    };
    let workspace = match COMMAND.get().map(String::as_str) {
        Some("add") => Workspace::discover_edit(nix, options, &Terminal),
        Some(
            "get" | "view" | "run" | "env" | "credential" | "log" | "audit" | "bundle" | "deploy"
            | "install" | "upload",
        ) => Workspace::discover_reading(nix, options, &Terminal),
        _ if rotating => Workspace::discover_rotation(nix, options),
        _ => Workspace::discover_for(nix, options),
    }?
    .with_profile(PROFILE.get().cloned().flatten());
    if workspace.unpinned_vault()? {
        NOTICE.call_once(|| Terminal.write("safix: this nested clone has no gitlink; the declaration repository does not record the vault commit.\n"));
    }
    Ok(workspace)
}

fn manage(action: safix_core::signing::Action<'_>) -> Result<ExitCode, Refusal> {
    safix_core::signing::manage(
        NIX.get().cloned().unwrap_or_default(),
        action,
        &Terminal,
        &mut prompt::Prompted,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn sign_command(args: &[String]) -> Result<ExitCode, Refusal> {
    use grammar::{MACHINE, USER};
    use safix_core::signing::Action;
    let (args, full) = match args {
        [flag, rest @ ..] | [rest @ .., flag] if flag == grammar::FULL.spelling => (rest, true),
        _ => (args, false),
    };
    manage(match args {
        [flag, name] if flag == MACHINE.spelling || flag == USER.spelling => {
            return hosts::sign(name, None, flag == USER.spelling, full);
        }
        [m, machine, u, person] if u == USER.spelling && m == MACHINE.spelling => {
            return hosts::sign(person, Some(machine), true, full);
        }
        [u, person, m, machine] if u == USER.spelling && m == MACHINE.spelling => {
            return hosts::sign(person, Some(machine), true, full);
        }
        [arg] if !full && arg == grammar::ADOPT.spelling => Action::Adopt,
        [arg] if !full && arg == grammar::ROSTER.spelling => Action::Roster,
        [arg] if !full && arg == grammar::DECLARATIONS.spelling => Action::Declarations,
        [arg] if !full && arg == grammar::NEW_ROSTER.spelling => Action::NewRoster,
        [path] if !full && !path.starts_with('-') => Action::File(path),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::SIGN.form,
            });
        }
    })
}

fn trust_command(args: &[String]) -> Result<ExitCode, Refusal> {
    use safix_core::signing::Action;
    manage(match args {
        [] => Action::Trust,
        [arg] if arg == grammar::TRUST_SHOW.spelling => Action::Show,
        [arg] if arg == grammar::FORGET.spelling => Action::Forget,
        _ => {
            return Err(Refusal::Usage {
                form: grammar::TRUST.form,
            });
        }
    })
}

/// Which help text an invocation asks for, if any.
///
/// The whole argument list is scanned rather than only its head, because the
/// shell runtime scans it: `safix list alice -h` explains `list` rather than
/// listing alice's secrets, and an operator who appends `-h` to a command they
/// have already typed gets the explanation.
fn help_requested(subcommand: &str, rest: &[String]) -> Option<&'static str> {
    if !rest.iter().any(|argument| {
        argument == grammar::HELP_SHORT.spelling || argument == grammar::HELP.spelling
    }) {
        return None;
    }
    Some(verb(subcommand).map_or(usage::SCAFFOLD, |verb| verb.help))
}

/// Every name a user holds, and what serves it.
fn list(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let workspace = workspace()?;
    let user = match arguments {
        [] => workspace.default_user()?,
        [user] => user.clone(),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::LIST.form,
            });
        }
    };
    let placements = workspace.placements()?;
    let held = placements
        .held_by(&user)
        .ok_or_else(|| Error::UnknownUser {
            user: user.clone(),
            declared: placements.users().map(str::to_owned).collect(),
            declarations: workspace.declared(),
        })?;

    // An explicit profile reports that profile's placements alone.
    workspace.require_profile()?;
    let narrowed: std::collections::BTreeMap<String, safix_core::model::Placement>;
    let held = if workspace.profile_selected() {
        let contract = workspace.contract()?;
        let names: std::collections::BTreeSet<&str> = contract
            .profiles
            .get(workspace.profile())
            .into_iter()
            .flat_map(|entries| entries.values())
            .filter_map(|entry| entry.placement.as_deref())
            .collect();
        narrowed = held
            .iter()
            .filter(|(name, _)| names.contains(name.as_str()))
            .map(|(name, placement)| (name.clone(), placement.clone()))
            .collect();
        &narrowed
    } else {
        held
    };

    // A stamp record that cannot be read is a refusal rather than a blank
    // cell, so the reader's own failure is raised here rather than folded
    // into the `-` a value with no record renders as.
    let mut recorded = std::collections::BTreeMap::new();
    let exposures = safix_core::exposure::Record::load(&workspace)?;
    let mut exposed = std::collections::BTreeSet::new();
    for (name, placement) in held {
        if exposures.open(&workspace, placement)? {
            exposed.insert(name.as_str());
        }
        let _ = recorded.insert(
            name.clone(),
            safix_core::stamps::read(&workspace, placement)?,
        );
    }
    let stamps = |name: &str| recorded.get(name).copied().flatten();

    let selected = workspace.profile_selected().then(|| workspace.profile());
    if json::requested() {
        let declared = workspace.contract()?;
        json::emit(
            &json::list::Document::new(
                user,
                json::context::declaration(&workspace),
                json::context::profile(&workspace),
                held,
                stamps,
                |name| json::context::contract(declared, workspace.profile(), name),
                safix_core::stamps::now(),
            )
            .exposing(&exposed)
            .asking(json::context::asked(declared, selected)),
        );
        return Ok(ExitCode::SUCCESS);
    }
    if held.is_empty() {
        crate::output::outln!("{} holds no secret.", workspace.declared().user(&user));
    } else {
        crate::output::out!("{}", table::aligned(&render::listing(held, stamps)));
        for name in exposed {
            crate::output::outln!("{user} {name}: exposed; run safix rotate --exposed");
        }
        for (name, entry) in held {
            if let Some(phase) = safix_core::service_rotation::phase(&workspace, entry)? {
                let owner = workspace
                    .placements()?
                    .minted_by(&user, name)
                    .unwrap_or(&user);
                crate::output::outln!("{}", phase.notice(owner, name));
            }
        }
    }
    // A flake's contract is an evaluation of its own, which a listing that needs
    // nothing else from it does not make.
    if let Some(declared) = workspace.contract_at_hand()? {
        let asked = json::context::asked(declared, selected);
        if !asked.is_empty() {
            crate::output::out!("{}", render::asked_each_run(&asked));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A committed JSON Schema, byte for byte, or the list of their names.
///
/// Reads nothing outside the binary, so it answers with no repository, no
/// `nix` and no identity.
fn schema_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    match arguments {
        [] => crate::output::out!("{}", json::schemas::listing()),
        [name] => match json::schemas::named(name) {
            Some(bytes) => crate::output::out!("{bytes}"),
            None => return Err(Refusal::UnknownSchema { name: name.clone() }),
        },
        _ => {
            return Err(Refusal::Usage {
                form: grammar::SCHEMA.form,
            });
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The text `--reason` takes, from the word after it, and the words after that.
fn reason_value(tail: &[String]) -> Result<(Supplied, &[String]), Refusal> {
    let (text, rest) = tail
        .split_first()
        .ok_or_else(|| Refusal::OptionNeedsValue {
            option: grammar::REASON.spelling.to_owned(),
        })?;
    Ok((Supplied::flag(text.clone()), rest))
}

/// One entry's value on standard output: decrypted, or a public output's as it
/// is stored.
///
/// The output is plaintext by design: it is what makes `get` pipeable, and it
/// is why the value travels as a [`safix_core::Secret`] right up to the write —
/// it is zeroed when this returns whether the write succeeded or not.
fn get(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut supplied = None;
    let mut fallback = true;
    let mut alternate = None;
    let mut arguments = arguments;
    while let Some((flag, tail)) = arguments.split_first() {
        if *flag == grammar::REASON.spelling && supplied.is_none() {
            let (reason, rest) = reason_value(tail)?;
            supplied = Some(reason);
            arguments = rest;
        } else if *flag == grammar::PENDING.spelling && alternate.is_none() {
            alternate = Some(safix_core::service_rotation::Read::Pending);
            arguments = tail;
        } else if *flag == grammar::PREVIOUS.spelling && alternate.is_none() {
            alternate = Some(safix_core::service_rotation::Read::Previous);
            arguments = tail;
        } else if *flag == grammar::NO_FALLBACK.spelling {
            fallback = false;
            arguments = tail;
        } else {
            break;
        }
    }
    let workspace = workspace()?;
    let (user, name) = match arguments {
        [name] => (workspace.default_user()?, name.clone()),
        [user, name] => (user.clone(), name.clone()),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::GET.form,
            });
        }
    };

    let access = Access::begin(
        &workspace,
        access::Verb::Get,
        supplied,
        &user,
        &[name.as_str()],
        &Terminal,
    )?;
    let placement = workspace.resolve_in_profile(&user, &name)?;
    if alternate.is_none()
        && fallback
        && !placement.fallback.is_empty()
        && !safix_core::deliver::holds_value(&workspace, placement)?
    {
        return get_elsewhere(&workspace, &access, placement, &user, name);
    }
    let Some(path) = workspace.stored_at(placement)? else {
        return Err(Workspace::no_value_yet(&user, &name, placement).into());
    };

    access.record(
        &Terminal,
        access::Mode::Named,
        &user,
        &[name.as_str()],
        None,
    )?;
    let (value, status) = if let Some(which) = alternate {
        (
            safix_core::service_rotation::read(&workspace, &user, &name, which)?,
            0,
        )
    } else {
        let decrypted = workspace.stored_value(placement, &path)?;
        (decrypted.value, decrypted.status)
    };
    let mut stdout = output::Stdout;
    value
        .write_to(&mut stdout)
        .and_then(|()| stdout.flush())
        .map_err(|cause| Error::SecretRead { cause })?;

    Ok(abort::exit_code(status))
}

/// [`get`] of an entry safix holds no value for, from the stores it falls back
/// on.
fn get_elsewhere(
    workspace: &safix_core::Workspace,
    access: &Access,
    placement: &safix_core::model::Placement,
    user: &str,
    name: String,
) -> Result<ExitCode, Refusal> {
    let answers = fallback::ask(
        workspace,
        &Terminal,
        &mut prompt::Prompted,
        &[fallback::Wanted {
            name: &name,
            fallback: &placement.fallback,
        }],
    )?;
    let (value, store) = match answers.into_iter().next() {
        Some(fallback::Answer::Held { value, store }) => (value, store),
        answer => {
            let asked = match answer {
                Some(fallback::Answer::Absent(stores)) => {
                    vec![format!("{name}: {}", stores.join(", "))]
                }
                _ => Vec::new(),
            };
            return Err(Error::ValueMissing {
                to_set: vec![name],
                to_generate: Vec::new(),
                asked,
            }
            .into());
        }
    };
    access.record_supplied(
        &Terminal,
        user,
        &[name.as_str()],
        None,
        std::iter::once((name.clone(), store)).collect(),
        Vec::new(),
    )?;
    let mut stdout = output::Stdout;
    value
        .write_to(&mut stdout)
        .and_then(|()| stdout.flush())
        .map_err(|cause| Error::SecretRead { cause })?;
    Ok(ExitCode::SUCCESS)
}

/// Which arm a `[<user>] [<name>]` argument list takes.
///
/// The rule `generate`, `view` and the nameless `edit` share, named once: a
/// lone argument is a user when the declarations declare a user by that name,
/// and an entry's name otherwise, so an entry whose name is also a person's is
/// reachable by naming both.
enum Grammar<'a> {
    /// No user and no name: choose from what the default user holds.
    PickForDefault,
    /// This user and no name: choose from what they hold.
    PickFor(&'a str),
    /// The default user's entry, by name.
    NamedForDefault(&'a str),
    /// This user's entry, by name.
    Named(&'a str, &'a str),
    /// More arguments than the form takes.
    Unusable,
}

/// Read an argument list against the declarations.
fn grammar<'a>(placements: &safix_core::model::Placements, arguments: &'a [String]) -> Grammar<'a> {
    match arguments {
        [] => Grammar::PickForDefault,
        [only] if placements.declares(only) => Grammar::PickFor(only),
        [only] => Grammar::NamedForDefault(only),
        [user, name] => Grammar::Named(user, name),
        _ => Grammar::Unusable,
    }
}

/// One key, decrypted to the terminal, named or chosen.
///
/// The stream is the distinction between this and [`get`]: `get` writes the
/// value to standard output and is what a pipeline calls, and this writes it to
/// the terminal. Standard output is the fallback where no terminal opens, so
/// `view <name>` in a pipeline is a working invocation rather than a refusal —
/// and nothing the picker drew can land in a redirected stream either way,
/// because the picker draws on the terminal alone and is not reached at all
/// when a name was given.
fn view_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::VIEW.form;
    let mut options = picker::Options::default();
    let mut supplied = None;
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::NO_PREVIEW.spelling => options.preview = false,
            word if word == grammar::REASON.spelling => {
                let (reason, after) = reason_value(tail)?;
                supplied = Some(reason);
                rest = after;
                continue;
            }
            flag if flag.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: flag.to_owned(),
                });
            }
            _ => break,
        }
        rest = tail;
    }

    // Before the evaluation, so keys typed meanwhile are the picker's query and
    // never echo; a word naming an entry gives the terminal back below.
    let mut held = (rest.len() < 2).then(tty::Raw::early).flatten();
    let workspace = workspace()?;
    let begin = |user: &str, named: &[&str]| {
        Access::begin(
            &workspace,
            access::Verb::View,
            supplied.clone(),
            user,
            named,
            &Terminal,
        )
    };
    let (user, name, access, mode) = match grammar(workspace.placements()?, rest) {
        Grammar::PickForDefault => {
            let user = workspace.default_user()?;
            let access = begin(&user, &[])?;
            let chosen = picker::choose(
                &workspace,
                &user,
                picker::Scope::Everything,
                options,
                &access,
                held.take(),
            )?;
            (user, chosen, access, access::Mode::Chosen)
        }
        Grammar::PickFor(user) => {
            let access = begin(user, &[])?;
            let chosen = picker::choose(
                &workspace,
                user,
                picker::Scope::Everything,
                options,
                &access,
                held.take(),
            )?;
            (user.to_owned(), chosen, access, access::Mode::Chosen)
        }
        Grammar::NamedForDefault(name) => {
            let user = workspace.default_user()?;
            let access = begin(&user, &[name])?;
            (user, name.to_owned(), access, access::Mode::Named)
        }
        Grammar::Named(user, name) => {
            let access = begin(user, &[name])?;
            (
                user.to_owned(),
                name.to_owned(),
                access,
                access::Mode::Named,
            )
        }
        Grammar::Unusable => return Err(Refusal::Usage { form: FORM }),
    };
    drop(held);

    let placement = workspace.resolve_in_profile(&user, &name)?;
    let Some(path) = workspace.stored_at(placement)? else {
        return Err(Workspace::no_value_yet(&user, &name, placement).into());
    };

    access.record(&Terminal, mode, &user, &[name.as_str()], None)?;
    let decrypted = workspace.stored_value(placement, &path)?;
    reveal(&decrypted.value).map_err(|cause| Error::SecretRead { cause })?;

    Ok(abort::exit_code(decrypted.status))
}

/// A value written to the terminal, or to standard output where no terminal
/// opens.
fn reveal(value: &safix_core::Secret) -> std::io::Result<()> {
    if let Some(terminal) = tty::probe() {
        let mut out: &std::fs::File = &terminal;
        value.write_to(&mut out).and_then(|()| out.flush())
    } else {
        let mut stdout = output::Stdout;
        value.write_to(&mut stdout).and_then(|()| stdout.flush())
    }
}

/// One value, typed twice or piped once, written and committed.
fn set_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    if let Some((flag, rest)) = arguments.split_first()
        && *flag == grammar::MISSING.spelling
    {
        return set_missing(rest);
    }
    // A run that will prompt takes echo off before it evaluates anything, so a
    // value typed meanwhile is never echoed; the prompt discards it unread.
    let _held = hold_terminal();
    let workspace = workspace()?;
    let (user, name) = match arguments {
        [name] => (workspace.default_user()?, name.clone()),
        [user, name] => (user.clone(), name.clone()),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::SET.form,
            });
        }
    };

    let mut source = value_source();
    let status = set::run(&workspace, &Terminal, source.as_mut(), &user, &name)?;
    Ok(abort::exit_code(status))
}

/// Every required entry without a value, asked for one at a time on a
/// terminal. A stream has `import` for several values at once.
fn set_missing(arguments: &[String]) -> Result<ExitCode, Refusal> {
    // As `set` does: echo is off before the evaluation and stays off between
    // one entry's prompts and the next's.
    let _held = hold_terminal();
    let workspace = workspace()?;
    let user = match arguments {
        [] => workspace.default_user()?,
        [user] => user.clone(),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::SET.form,
            });
        }
    };
    if !stream::stdin_is_a_terminal() {
        return Err(Error::MissingNeedsTerminal.into());
    }
    let status = set::run_missing(&workspace, &Terminal, &mut prompt::Prompted, &user)?;
    Ok(abort::exit_code(status))
}

/// Echo held off for the whole of a run that may ask for a hidden value at the
/// terminal, taken before anything slow; see [`tty::Hold`].
///
/// Taken only when standard input is a terminal, which is the fork `set` reads
/// its value by, so a run fed from a pipe leaves the terminal alone.
fn hold_terminal() -> Option<tty::Hold> {
    stream::stdin_is_a_terminal().then(tty::hold).flatten()
}

/// Whether a `sync` or `audit` over `target` may ask for a database or master
/// password: the keepassxc and bitwarden targets do, and the others never ask.
const fn may_ask_a_password(target: Option<bridge::Target>) -> bool {
    matches!(
        target,
        None | Some(bridge::Target::Keepassxc | bridge::Target::Bitwarden)
    )
}

/// Where `set` reads its value from: the person when one is typing, the stream
/// when one is not.
///
/// The fork is the terminal test on standard input and nothing else, which is the
/// branch `clan vars set` takes, so one piece of calling code scripts both
/// commands. Neither side changes the other: a terminal still gets the hidden
/// double prompt, and a pipe gets the bytes it sent with no prompt and no
/// confirmation — see [`stream`] for why dropping the confirmation there is the
/// point rather than a concession.
fn value_source() -> Box<dyn set::ValueSource> {
    if stream::stdin_is_a_terminal() {
        Box::new(prompt::Prompted)
    } else {
        Box::new(stream::Piped)
    }
}

/// One value, opened in the operator's editor, written and committed.
///
/// The editor is settled before anything else happens, including before the
/// picker opens on the nameless form: a refusal after a person has browsed a
/// list and had values decrypted for a preview is a refusal that wasted their
/// time and decrypted values for nothing. [`edit::run`] keeps its own identical
/// call, so a second embedder of the library gets the same ordering without
/// depending on this caller's discipline.
fn edit_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::EDIT.form;
    let mut options = edit::Options::default();
    let mut offered = picker::Options::default();
    let mut positional: Vec<String> = Vec::new();
    let mut rest = arguments;

    let mut supplied = None;
    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                options.allow_disk_staging = true;
            }
            word if word == grammar::NO_PREVIEW.spelling => offered.preview = false,
            word if word == grammar::REASON.spelling => {
                let (reason, after) = reason_value(tail)?;
                supplied = Some(reason);
                rest = after;
                continue;
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => positional.push(first.clone()),
        }
        rest = tail;
    }

    // As `view` does, and only for the form that picks: the terminal is taken
    // before the declarations are evaluated, so what is typed meanwhile is the
    // query and never echo on the operator's screen.
    let held = positional.is_empty().then(tty::Raw::early).flatten();
    let workspace = workspace()?;
    // Settled before the picker opens. `edit::run` reads it again, and that
    // duplication is deliberate: it keeps the ordering guarantee the library's
    // own rather than this caller's.
    edit::Editor::from_environment()?;
    let begin = |user: &str, named: &[&str]| {
        Access::begin(
            &workspace,
            access::Verb::Edit,
            supplied.clone(),
            user,
            named,
            &Terminal,
        )
    };
    let (user, name, access, mode) = match positional.as_slice() {
        [] => {
            let user = workspace.default_user()?;
            let access = begin(&user, &[])?;
            let chosen = picker::choose(
                &workspace,
                &user,
                picker::Scope::Editable,
                offered,
                &access,
                held,
            )?;
            (user, chosen, access, access::Mode::Chosen)
        }
        [name] => {
            let user = workspace.default_user()?;
            let access = begin(&user, &[name.as_str()])?;
            (user, name.clone(), access, access::Mode::Named)
        }
        [user, name] => {
            let access = begin(user, &[name.as_str()])?;
            (user.clone(), name.clone(), access, access::Mode::Named)
        }
        _ => return Err(Refusal::Usage { form: FORM }),
    };

    // Before `edit::run` decrypts the current value into staging.
    access.record(&Terminal, mode, &user, &[name.as_str()], None)?;
    let status = edit::run(&workspace, &Terminal, &user, &name, options)?;
    Ok(abort::exit_code(status))
}

/// What each declared recovery key can open, narrowed to one person's entries
/// when a report is; empty, with nothing more evaluated, where none is declared.
fn recovery_keys(
    workspace: &safix_core::Workspace,
    only: Option<&str>,
) -> Result<Vec<safix_core::recovery::Opened>, Refusal> {
    let notes = &workspace.governed_files()?.recovery_keys;
    if notes.is_empty() {
        return Ok(Vec::new());
    }
    let mut opened = safix_core::recovery::opened(workspace.placements()?, notes);
    if let Some(user) = only {
        for key in &mut opened {
            key.entries.retain(|entry| entry.user == user);
        }
        opened.retain(|key| !key.entries.is_empty());
    }
    Ok(opened)
}

/// The policy regenerated, every governed file re-wrapped to it, and — with
/// a vault declared — readable-layout content relocated into or out of it.
fn fix_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::FIX.form;
    let mut assume_yes = false;
    let mut rollback = false;
    let mut lost = false;
    for argument in arguments {
        match argument.as_str() {
            word if word == grammar::YES.spelling => assume_yes = true,
            word if word == grammar::VAULT_ROLLBACK.spelling => rollback = true,
            word if word == grammar::RECORD_KEY_LOSS.spelling => lost = true,
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    }
    if lost && rollback {
        return Err(Refusal::Usage { form: FORM });
    }
    let workspace = workspace()?;
    let status = fix::run(&workspace, &Terminal, assume_yes, rollback, &mut || {
        if lost || !crate::stream::stdin_is_a_terminal() {
            return Ok(lost);
        }
        adduser::Confirm::scaffold(
            &mut prompt::Prompted,
            "Could an old key have been lost or seen? Yes records the values for replacement. [y/N] ",
        )
    })?;
    crate::output::err!(
        "{}",
        render::recovery_keys(&recovery_keys(&workspace, None)?)
    );
    Ok(abort::exit_code(status))
}

/// Remove the generated files no declaration names, asked once.
fn prune_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut assume_yes = false;
    for argument in arguments {
        match argument.as_str() {
            word if word == grammar::YES.spelling => assume_yes = true,
            _ => {
                return Err(Refusal::Usage {
                    form: grammar::PRUNE.form,
                });
            }
        }
    }
    let workspace = workspace()?;
    safix_core::prune::run(&workspace, &Terminal, &mut prompt::Prompted, assume_yes)?;
    Ok(ExitCode::SUCCESS)
}

/// The drift report.
fn check_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut explain = false;
    let mut positional = Vec::new();
    for argument in arguments {
        match argument.as_str() {
            word if word == grammar::EXPLAIN.spelling => explain = true,
            flag if flag.starts_with("--") => {
                return Err(Refusal::Usage {
                    form: grammar::CHECK.form,
                });
            }
            _ => positional.push(argument.clone()),
        }
    }
    let only = match positional.as_slice() {
        [] => None,
        [user] => Some(user.clone()),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::CHECK.form,
            });
        }
    };
    // The document already carries the account `--explain` prints.
    if explain && json::requested() {
        return Err(Refusal::Usage {
            form: grammar::CHECK.form,
        });
    }
    let workspace = match workspace() {
        Ok(ws) => ws,
        Err(Refusal::Runtime(safix_core::Error::SigningRefused { reason })) => {
            let (root, source) = Workspace::origin(&NIX.get().cloned().unwrap_or_default())?;
            let declaration = json::context::origin(&root, &source);
            let findings = [check::Finding::SignatureInvalid { reason }];
            if json::requested() {
                let profile = PROFILE
                    .get()
                    .cloned()
                    .flatten()
                    .unwrap_or_else(|| String::from("default"));
                json::emit(&json::check::Document::new(
                    only,
                    declaration,
                    profile,
                    &findings,
                    Vec::new(),
                ));
            } else {
                crate::output::err!("{}", render::report(&findings, &declaration.declared()));
            }
            return Ok(ExitCode::from(1));
        }
        Err(other) => return Err(other),
    };
    if let Some(user) = &only {
        workspace.require_user(user)?;
    }

    let findings = if json::requested() {
        check::run(&workspace, only.as_deref())?
    } else {
        check::run_with_history(&workspace, only.as_deref(), Some(&Terminal))?
    };
    let opened = recovery_keys(&workspace, only.as_deref())?;
    if !json::requested() {
        for entry in rotate::overlaps(&workspace, only.as_deref())? {
            crate::output::errln!("{entry}");
        }
    }
    if json::requested() || explain {
        let placements = workspace.placements()?;
        let declared = workspace.contract()?;
        let entries = json::explain::explain(placements, &findings, only.as_deref(), |name| {
            json::context::contract(declared, workspace.profile(), name)
        });
        if json::requested() {
            json::emit(
                &json::check::Document::new(
                    only,
                    json::context::declaration(&workspace),
                    json::context::profile(&workspace),
                    &findings,
                    entries,
                )
                .with_recovery_keys(&opened),
            );
        } else {
            crate::output::err!("{}", render::report(&findings, &workspace.declared()));
            crate::output::err!("{}", render::explanation(&entries));
            crate::output::err!("{}", render::recovery_keys(&opened));
        }
    } else {
        crate::output::err!("{}", render::report(&findings, &workspace.declared()));
        crate::output::err!("{}", render::recovery_keys(&opened));
    }
    Ok(if findings.iter().any(check::Finding::fails) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Every generator with something to mint, or the one that writes a name.
///
/// Both flags are read before the positional arguments and in either order,
/// because `--yes` answers a question `--regenerate` is what raises.
///
/// A flag this verb does not take is refused with the form rather than read as a
/// secret's name, and that matters here more than it reads: `--no-sandbox` is
/// the flag clan offers and safix does not, so an operator reaching for it gets
/// the usage line rather than a refusal about a name nobody declared — and there
/// is nothing it could be spelled as that would suspend the envelope.
fn generate_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::GENERATE.form;
    let mut options = generate::Options::default();
    let mut tags: Vec<String> = Vec::new();
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::REGENERATE.spelling => options.regenerate = true,
            word if word == grammar::YES.spelling => options.assume_yes = true,
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                options.allow_disk_staging = true;
            }
            word if word == grammar::TAG.spelling => {
                let Some((tag, after)) = tail.split_first() else {
                    return Err(Refusal::Usage { form: FORM });
                };
                tags.push(tag.clone());
                rest = after;
                continue;
            }
            flag if flag.starts_with("--") => return Err(Refusal::Usage { form: FORM }),
            _ => break,
        }
        rest = tail;
    }

    // A generator's hidden prompts come after the evaluation and the runs before
    // them, so echo is held off from here.
    let _held = hold_terminal();
    let workspace = discover(true)?;
    // A tag selects among one person's generators, so it takes a person and
    // no name: naming a value as well would be two selections of which one
    // has to lose.
    let (user, name) = match rest {
        [] => (workspace.default_user()?, None),
        [only] if !tags.is_empty() => (only.clone(), None),
        _ if !tags.is_empty() => return Err(Refusal::Usage { form: FORM }),
        // The one argument is a user when the declarations declare a user by
        // that name, and a secret's name otherwise. `generate`, `view` and the
        // nameless `edit` share the rule, because all three mean something with
        // no secret named at all; an entry whose name is also a person's is
        // reachable by naming both.
        [only] if workspace.placements()?.declares(only) => (only.clone(), None),
        [only] => (workspace.default_user()?, Some(only.clone())),
        [user, name] => (user.clone(), Some(name.clone())),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    let select = match (&name, tags.is_empty()) {
        (Some(name), _) => generate::Select::Name(name),
        (None, false) => generate::Select::Tags(&tags),
        (None, true) => generate::Select::All,
    };

    let status = generate::run(
        &workspace,
        &Terminal,
        &mut prompt::Prompted,
        &user,
        select,
        options,
    )?;
    Ok(abort::exit_code(status))
}

/// The target, mapping names and `--direction` filter `sync` and `audit`
/// share one grammar for.
struct Dispatch {
    /// `clan`, `keepassxc`, or absent for every target.
    target: Option<bridge::Target>,
    /// Every mapping name given after the target, in the order given.
    names: Vec<String>,
    /// `--direction`'s value, when given.
    direction: Option<Direction>,
    dry_run: bool,
}

/// Parse `sync`'s and `audit`'s shared dispatch grammar:
/// `[<target>] [<mapping>...] [--direction <value>]`.
///
/// `verb` names which of the two is asking, for the "a mapping name needs a
/// target" refusal's own remedy, which names both forms; `form` is the usage
/// line an unrecognised option or a malformed `--direction` value is refused
/// with.
fn parse_dispatch(
    verb: &'static str,
    form: &'static str,
    arguments: &[String],
) -> Result<Dispatch, Refusal> {
    let mut rest = arguments;
    let target = match rest.first().map(String::as_str) {
        Some("clan") => Some(bridge::Target::Clan),
        Some("keepassxc") => Some(bridge::Target::Keepassxc),
        Some("pass") => Some(bridge::Target::Pass),
        Some("bitwarden") => Some(bridge::Target::Bitwarden),
        // `1password` and never `op`: one spelling per target, and `op` is the
        // name of the program the transport invokes.
        Some("1password") => Some(bridge::Target::OnePassword),
        Some(word) => safix_core::target_report::StoreTarget::of(word).map(bridge::Target::Store),
        None => None,
    };
    if target.is_some()
        && let Some((_, tail)) = rest.split_first()
    {
        rest = tail;
    }

    let mut names = Vec::new();
    let mut direction = None;
    let mut dry_run = false;
    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::DIRECTION.spelling => {
                let Some((value, after)) = tail.split_first() else {
                    return Err(Refusal::OptionNeedsValue {
                        option: grammar::DIRECTION.spelling.to_owned(),
                    });
                };
                direction = Some(match value.as_str() {
                    "clan-to-safix" => Direction::ClanToSafix,
                    "safix-to-clan" => Direction::SafixToClan,
                    "two-way" => Direction::TwoWay,
                    _ => return Err(Refusal::Usage { form }),
                });
                rest = after;
            }
            word if verb == "sync" && word == grammar::DRY_RUN.spelling => {
                dry_run = true;
                rest = tail;
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            name if target.is_none() => {
                return Err(Error::MappingNameNeedsTarget {
                    verb,
                    name: name.to_owned(),
                }
                .into());
            }
            name if bridge::RESERVED_MAPPING_WORDS.contains(&name)
                || safix_core::target_report::StoreTarget::of(name).is_some() =>
            {
                return Err(Error::ReservedMappingWord {
                    word: name.to_owned(),
                }
                .into());
            }
            name => {
                names.push(name.to_owned());
                rest = tail;
            }
        }
    }

    if direction.is_some() && target != Some(bridge::Target::Clan) {
        return Err(Error::DirectionOnWrongTarget {
            target: match target {
                Some(bridge::Target::Keepassxc) => "the keepassxc target",
                Some(bridge::Target::Pass) => "the pass target",
                Some(bridge::Target::Bitwarden) => "the bitwarden target",
                Some(bridge::Target::OnePassword) => "the 1password target",
                Some(bridge::Target::Store(store)) => store.phrase(),
                _ => "every target, with none named",
            },
        }
        .into());
    }

    Ok(Dispatch {
        target,
        names,
        direction,
        dry_run,
    })
}

/// The bridge report, over the named target or all of them, narrowed by mapping
/// names and, for the clan target, `--direction`.
///
/// A verb rather than rows in `check`, and the exit codes are `check`'s: zero
/// when every compared mapping's two sides agree, one when any of them does
/// not. `lingering` entries never move the exit status, on any target.
fn audit_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::AUDIT.form;
    let dispatch = parse_dispatch("audit", FORM, arguments)?;

    let _held = may_ask_a_password(dispatch.target)
        .then(hold_terminal)
        .flatten();
    let workspace = workspace()?;
    let report = audit::run(
        &workspace,
        &mut prompt::Prompted,
        dispatch.target,
        dispatch.direction,
        &dispatch.names,
    )?;
    // Without the notes: they are in an attribute an audit does not otherwise
    // evaluate, and the placements alone name every key an entry gives access.
    let opened =
        safix_core::recovery::opened(workspace.placements()?, &std::collections::BTreeMap::new());
    if json::requested() {
        json::emit(&json::audit::Document::new(&report).with_recovery_keys(&opened));
    } else {
        crate::output::err!("{}", render::audit(&report));
        crate::output::err!("{}", render::recovery_keys(&opened));
    }

    Ok(if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn planned_imports(run: bridge::Run, report: bridge::bridge_sync::Report) -> Vec<String> {
    run.transferred
        .into_iter()
        .filter(|entry| {
            entry.direction == Direction::ClanToSafix
                && matches!(entry.outcome, bridge::Outcome::Updated)
        })
        .map(|entry| entry.safix)
        .chain(
            report
                .converged
                .into_iter()
                .filter(|entry| {
                    matches!(
                        entry.outcome,
                        bridge::bridge_sync::Outcome::UpdatedTowardSafix
                    )
                })
                .map(|entry| entry.safix),
        )
        .collect()
}

/// The two targets `sync` converges, over the named one or both, narrowed by
/// mapping names and, for the clan target, `--direction`.
///
/// The exit code is zero when every mapping on every target the run scoped to
/// converged without a conflict, a refusal, or an unjudgeable side.
fn sync_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::SYNC.form;
    let dispatch = parse_dispatch("sync", FORM, arguments)?;

    let _held = may_ask_a_password(dispatch.target)
        .then(hold_terminal)
        .flatten();
    let workspace = workspace()?;
    let progress: &dyn Progress = if json::requested() {
        &json::JsonTerminal
    } else {
        &Terminal
    };
    let mut out = String::new();
    let mut document = json::sync::Document {
        dry_run: dispatch.dry_run.then_some(true),
        ..Default::default()
    };
    if dispatch.dry_run {
        out.push_str("Dry run: proposed changes only; nothing written.\n");
    }
    let mut refused = false;
    let mut imports = Vec::new();

    if matches!(dispatch.target, None | Some(bridge::Target::Clan)) {
        let run = bridge::sync(
            &workspace,
            progress,
            dispatch.direction,
            &dispatch.names,
            dispatch.dry_run,
        )?;
        refused |= run.refused();
        out.push_str(&render::transfer(&run));

        let converged = bridge::bridge_sync::converge(
            &workspace,
            progress,
            dispatch.direction,
            &dispatch.names,
            dispatch.dry_run,
        )?;
        refused |= !converged.is_clean();
        out.push_str(&render::bridge_sync(&converged));
        document.clan(&run, &converged);
        if dispatch.dry_run && dispatch.target.is_none() {
            imports = planned_imports(run, converged);
        }
    }
    if dispatch.target != Some(bridge::Target::Clan) {
        let runs = sync::run(
            &workspace,
            progress,
            &mut prompt::Prompted,
            dispatch.target,
            &dispatch.names,
            dispatch.dry_run.then_some(imports.as_slice()),
        )?;
        refused |= !runs.is_clean();
        if let Some(report) = &runs.keepassxc {
            out.push_str(&render::sync(report));
            document.keepassxc(report);
        }
        if let Some(report) = &runs.pass {
            out.push_str(&render::pass(report));
            document.pass(report);
        }
        if let Some(report) = &runs.bitwarden {
            out.push_str(&render::bitwarden(report));
            document.bitwarden(report);
        }
        if let Some(report) = &runs.onepassword {
            out.push_str(&render::onepassword(report));
            document.onepassword(report);
        }
        for report in &runs.stores {
            out.push_str(&render::store_target(report));
            document.store_target(report);
        }
    }

    if json::requested() {
        json::emit(&document.finish(!refused));
    } else {
        crate::output::err!("{out}");
    }
    Ok(if refused {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Whether the words after a kind ask for a hybrid identity: nothing and
/// `--hybrid` do, `--classic` does not, and anything else is not a request.
fn hybrid_requested(words: &[String]) -> Option<bool> {
    match words {
        [] => Some(true),
        [only] if only == grammar::HYBRID.spelling => Some(true),
        [only] if only == grammar::CLASSIC.spelling => Some(false),
        _ => None,
    }
}

/// An age identity for a person who has none, or their own public recipient
/// with `--show`.
fn keygen_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::KEYGEN.form;
    if let [kind_flag, kind, rest @ ..] = arguments
        && kind_flag == grammar::KIND_AGE.spelling
    {
        match kind.as_str() {
            "age" => {
                let hybrid = hybrid_requested(rest).ok_or(Refusal::Usage { form: FORM })?;
                let recipient = safix_core::identity::generate_age(hybrid)?;
                Terminal.write(&format!("Public recipient: {recipient}\nPrivate identity: {}\nDeclare the public recipient for your safix user; keep an independently verified encrypted backup.\n", keygen::identity_file().display()));
                if let Some(notice) = keygen::standalone_sops_notice(
                    cfg!(target_os = "macos"),
                    &keygen::identity_file(),
                    std::env::var_os("XDG_CONFIG_HOME").as_deref(),
                    std::env::var_os("HOME").as_deref(),
                    std::env::var_os("SOPS_AGE_KEY_FILE").as_deref(),
                ) {
                    Terminal.write(&notice);
                }
            }
            "pgp" => {
                let mut uid = None;
                let mut expires = "2y";
                let mut flags = rest.iter();
                while let Some(flag) = flags.next() {
                    match flag.as_str() {
                        word if word == grammar::UID.spelling && uid.is_none() => {
                            uid = flags.next().map(String::as_str);
                        }
                        word if word == grammar::EXPIRES.spelling => {
                            expires = flags
                                .next()
                                .map(String::as_str)
                                .ok_or(Refusal::Usage { form: FORM })?;
                        }
                        _ => return Err(Refusal::Usage { form: FORM }),
                    }
                }
                safix_core::identity::generate_pgp(
                    uid.ok_or(Refusal::Usage { form: FORM })?,
                    expires,
                    &Terminal,
                )?;
            }
            _ => return Err(Refusal::Usage { form: FORM }),
        }
        return Ok(ExitCode::SUCCESS);
    }

    if let [first, rest @ ..] = arguments
        && first == grammar::SHOW.spelling
    {
        if !rest.is_empty() {
            return Err(Refusal::Usage { form: FORM });
        }
        keygen::show(&Terminal)?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut for_someone_else = false;
    let mut hybrid = None;
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        if first == grammar::FOR_SOMEONE_ELSE.spelling && !for_someone_else {
            for_someone_else = true;
        } else if hybrid.is_none()
            && let Some(kind) = hybrid_requested(std::slice::from_ref(first))
        {
            hybrid = Some(kind);
        } else {
            break;
        }
        rest = tail;
    }
    let hybrid = hybrid.unwrap_or(true);

    let named = match rest {
        [] => None,
        [user] if !user.starts_with('-') => Some(user.clone()),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    let workspace = workspace()?;
    let user = match named {
        Some(user) => user,
        None => workspace.default_user()?,
    };

    keygen::run(&workspace, &Terminal, &user, for_someone_else, hybrid)?;
    Ok(ExitCode::SUCCESS)
}

fn migrate_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::MIGRATE.form;
    // `plan` was a plan file's name before it was a subcommand.
    const PLAN_FORM: &str = "migrate plan --from <agenix|agenix-rekey|sops-nix> \
        --out <directory>, or, to execute a plan file named plan, safix migrate ./plan";
    let status = match arguments {
        [word] if word == "plan" => return Err(Refusal::Usage { form: PLAN_FORM }),
        [word, rest @ ..] if word == "plan" => migrate_plan(rest)?,
        [plan] if plan != grammar::ABANDON.spelling => {
            safix_core::migrate::run(std::path::Path::new(plan), &Terminal, &|| {
                Ok(
                    Workspace::discover_with(NIX.get().cloned().unwrap_or_default())?
                        .with_profile(PROFILE.get().cloned().flatten()),
                )
            })?
        }
        [flag, plan] if flag == grammar::ABANDON.spelling => {
            safix_core::migrate::abandon(std::path::Path::new(plan), &Terminal)?
        }
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    Ok(abort::exit_code(status))
}

/// `safix migrate plan`: read another tool's configuration and write a plan.
fn migrate_plan(arguments: &[String]) -> Result<i32, Refusal> {
    use safix_core::migrate::generate::{Hosts, Request, Tool};
    const FORM: &str = grammar::MIGRATE.form;
    let refused = |reason: String| Refusal::from(safix_core::Error::MigrationRefused { reason });
    let mut tool = None;
    let mut out = None;
    let mut rules = None;
    let mut hosts = None;
    let mut sops_config = None;
    let mut subjects = None;
    let mut holder = None;
    let mut renames = Vec::new();
    let mut source_identities = Vec::new();
    let mut target_identities = Vec::new();
    let mut words = arguments.iter();
    while let Some(flag) = words.next() {
        let value = words.next().ok_or(Refusal::Usage { form: FORM })?;
        let once = |slot: &mut Option<std::path::PathBuf>| {
            if slot.replace(std::path::PathBuf::from(value)).is_some() {
                return Err(Refusal::Usage { form: FORM });
            }
            Ok(())
        };
        match flag.as_str() {
            word if word == grammar::MIGRATE_FROM.spelling => {
                let named = Tool::named(value).ok_or_else(|| {
                    refused(format!(
                        "{} takes {}, not {value}",
                        grammar::MIGRATE_FROM.spelling,
                        Tool::NAMES.join(", ")
                    ))
                })?;
                if tool.replace(named).is_some() {
                    return Err(Refusal::Usage { form: FORM });
                }
            }
            word if word == grammar::MIGRATE_OUT.spelling => once(&mut out)?,
            word if word == grammar::MIGRATE_RULES.spelling => once(&mut rules)?,
            word if word == grammar::MIGRATE_SOPS_CONFIG.spelling => once(&mut sops_config)?,
            word if word == grammar::MIGRATE_SUBJECTS.spelling => once(&mut subjects)?,
            word if word == grammar::MIGRATE_HOSTS.spelling
                || word == grammar::MIGRATE_FLAKE.spelling =>
            {
                let path = std::path::PathBuf::from(value);
                let given = if word == grammar::MIGRATE_HOSTS.spelling {
                    Hosts::File(path)
                } else {
                    Hosts::Flake(path)
                };
                if hosts.replace(given).is_some() {
                    return Err(refused(
                        "host configurations come from one --hosts file or one --flake, not several"
                            .to_owned(),
                    ));
                }
            }
            word if word == grammar::MIGRATE_HOLDER.spelling => {
                if holder.replace(value.clone()).is_some() {
                    return Err(Refusal::Usage { form: FORM });
                }
            }
            word if word == grammar::MIGRATE_RENAME.spelling => {
                let (source, name) = value.rsplit_once('=').ok_or_else(|| {
                    refused(format!(
                        "{} takes <source>=<name>, not {value}",
                        grammar::MIGRATE_RENAME.spelling
                    ))
                })?;
                renames.push((source.to_owned(), name.to_owned()));
            }
            word if word == grammar::MIGRATE_SOURCE_IDENTITY.spelling => {
                source_identities.push(std::path::PathBuf::from(value));
            }
            word if word == grammar::MIGRATE_TARGET_IDENTITY.spelling => {
                target_identities.push(std::path::PathBuf::from(value));
            }
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    }
    let (Some(tool), Some(out)) = (tool, out) else {
        return Err(Refusal::Usage { form: FORM });
    };
    let request = Request {
        tool,
        rules,
        sops_config,
        hosts,
        subjects,
        holder,
        renames,
        source_identities,
        target_identities,
        out,
    };
    Ok(safix_core::migrate::generate::run(
        &request,
        &NIX.get().cloned().unwrap_or_default(),
        &Terminal,
    )?)
}

fn identity_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::IDENTITY_VERB.form;
    let (kind, file, flags) = match arguments {
        [operation, kind, file, flags @ ..] if operation == "backup" => {
            (Some(kind.as_str()), file, flags)
        }
        [operation, file, flags @ ..] if operation == "restore" => (None, file, flags),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    let absolute = |path: &str| {
        std::path::absolute(path).map_err(|cause| safix_core::Error::KeyManagement {
            reason: format!("cannot resolve identity artifact path: {cause}"),
        })
    };
    let mut identities = safix_core::ciphertext::Identities::default();
    let mut recipients = Vec::new();
    let mut supplied = None;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let value = flags.next().ok_or(Refusal::Usage { form: FORM })?;
        match flag.as_str() {
            word if word == grammar::RECIPIENT.spelling && kind.is_some() => {
                recipients.push(value.clone());
            }
            word if word == grammar::REASON.spelling && kind.is_some() && supplied.is_none() => {
                supplied = Some(Supplied::flag(value.clone()));
            }
            word if word == grammar::AGE_KEY_FILE.spelling && identities.age_key_file.is_none() => {
                identities.age_key_file = Some(absolute(value)?);
            }
            word if word == grammar::GNUPG_HOME.spelling && identities.gnupg_home.is_none() => {
                identities.gnupg_home = Some(absolute(value)?);
            }
            _ => return Err(Refusal::Usage { form: FORM }),
        }
    }
    let path = absolute(file)?;
    if let Some(kind) = kind {
        // The private identity is read by the backup, so the record comes first.
        let holder = safix_core::login_name();
        let entry = format!("{kind}-identity");
        let named = [entry.as_str()];
        let access = match workspace() {
            Ok(workspace) => Access::begin(
                &workspace,
                access::Verb::IdentityBackup,
                supplied,
                &holder,
                &named,
                &Terminal,
            )?,
            Err(_) => Access::begin_without_repository(
                access::Verb::IdentityBackup,
                supplied,
                &holder,
                &named,
                &Terminal,
            )?,
        };
        access.record(&Terminal, access::Mode::Named, &holder, &named, None)?;
        safix_core::identity::backup(kind, &path, &recipients, &identities, &Terminal)?;
    } else {
        safix_core::identity::restore(&path, &identities, &Terminal)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Declare a person who holds nothing yet.
///
/// Flags are read in any order and around the two positionals, because `--host`
/// is repeatable and a caller adding a second one should not have to know where
/// the name and the recipient sit.
fn adduser_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::ADDUSER.form;
    let mut hosts = Vec::new();
    let mut assume_yes = false;
    let mut positional: Vec<String> = Vec::new();
    let mut rest = arguments;

    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::HOST.spelling => match tail.split_first() {
                Some((host, after)) => {
                    hosts.push(host.clone());
                    rest = after;
                }
                None => return Err(Refusal::HostNeedsHostname),
            },
            word if word == grammar::YES.spelling => {
                assume_yes = true;
                rest = tail;
            }
            "--" => {
                positional.extend(tail.iter().cloned());
                rest = &[];
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => {
                positional.push(first.clone());
                rest = tail;
            }
        }
    }

    let [name, recipient] = positional.as_slice() else {
        return Err(Refusal::Usage { form: FORM });
    };

    let workspace = workspace()?;
    adduser::run(
        &workspace,
        &Terminal,
        &mut prompt::Prompted,
        &adduser::Request {
            name: name.clone(),
            recipient: recipient.clone(),
            hosts,
            assume_yes,
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

fn removeuser_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let usage = || Refusal::Usage {
        form: grammar::REMOVEUSER.form,
    };
    let mut args = arguments.iter().map(String::as_str);
    let mut request = safix_core::removeuser::Request::default();
    while let Some(arg) = args.next() {
        match arg {
            word if word == grammar::SUCCESSOR.spelling && request.successor.is_none() => {
                request.successor = Some(
                    args.next()
                        .filter(|s| !s.starts_with('-'))
                        .ok_or_else(usage)?,
                );
            }
            word if word == grammar::DISCARD_ENTRIES.spelling => request.discard = true,
            word if word == grammar::DRY_RUN.spelling => request.preview = true,
            word if word == grammar::YES.spelling => request.assume_yes = true,
            name if !name.starts_with('-') && request.name.is_empty() => request.name = name,
            _ => return Err(usage()),
        }
    }
    if request.name.is_empty() || request.discard && request.successor.is_some() {
        return Err(usage());
    }
    let _held = hold_terminal();
    let ws = safix_core::removeuser::open(
        NIX.get().cloned().unwrap_or_default(),
        safix_core::signing::Options {
            scope: Scope::All,
            ..Default::default()
        },
        &Terminal,
    )?;
    safix_core::removeuser::run(&ws, &Terminal, &mut prompt::Prompted, &request)?;
    Ok(ExitCode::SUCCESS)
}

/// One hardware key, from a blank card to a proven recovery identity.
///
/// The flags are read in any order and around the one positional, which is what
/// `adduser` does and for the same reason: a run that has to remember where the
/// person's name sits among six options is a run an operator gets wrong.
///
/// Anything naming an OTP slot is refused by name here rather than as an unknown
/// option, because the operator asking has a hazard to be told about — see
/// [`Error::OtpRefused`]. The list is the spellings somebody would plausibly
/// reach for, and it is a refusal rather than a silent ignore.
fn enroll_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const OTP_SPELLINGS: [&str; 5] = [
        grammar::OTP.spelling,
        grammar::OTP_SLOT.spelling,
        grammar::CHALLENGE_RESPONSE.spelling,
        grammar::PROGRAM_OTP.spelling,
        grammar::HMAC_SHA1.spelling,
    ];

    let mut options = enroll::Options::default();
    let mut plugin = enroll::plugin::Request::default();
    let mut plugin_flags = false;
    let mut positional: Vec<String> = Vec::new();
    let mut rest = arguments;

    while let Some((first, tail)) = rest.split_first() {
        let valued = |sink: &mut String| match tail.split_first() {
            Some((value, after)) => {
                sink.clone_from(value);
                Ok(after)
            }
            None => Err(Refusal::OptionNeedsValue {
                option: first.clone(),
            }),
        };
        match first.as_str() {
            otp if OTP_SPELLINGS.contains(&otp) => return Err(Error::OtpRefused.into()),
            word if word == grammar::SERIAL.spelling => {
                let mut held = String::new();
                rest = valued(&mut held)?;
                options.serial = Some(held);
            }
            word if word == grammar::SLOT.spelling => {
                let mut held = String::new();
                rest = valued(&mut held)?;
                options.slot = Some(held);
            }
            word if word == grammar::PIN_POLICY.spelling => rest = valued(&mut options.pin_policy)?,
            word if word == grammar::TOUCH_POLICY.spelling => {
                rest = valued(&mut options.touch_policy)?;
            }
            word if word == grammar::STORE_DATABASE.spelling => {
                let mut held = String::new();
                rest = valued(&mut held)?;
                options.mirror.database = Some(std::path::PathBuf::from(held));
            }
            word if word == grammar::NO_STORE_PIN.spelling => {
                options.store_pin = false;
                rest = tail;
            }
            word if word == grammar::MIRROR_TO_STORE.spelling => {
                options.mirror.mirror = true;
                rest = tail;
            }
            word if word == grammar::TRUST_DECLARED_RECIPIENTS.spelling => {
                options.trust_declared_recipients = true;
                rest = tail;
            }
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                options.allow_disk_staging = true;
                rest = tail;
            }
            word if PLUGIN_FLAGS.contains(&word) => {
                let mut held = String::new();
                rest = valued(&mut held)?;
                plugin_flag(&mut plugin, word, &held);
                plugin_flags = true;
            }
            "--" => {
                positional.extend(tail.iter().cloned());
                rest = &[];
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => {
                positional.push(first.clone());
                rest = tail;
            }
        }
    }

    if plugin_flags {
        options.plugin = Some(enroll_plugin_form(&options, plugin)?);
    }

    run_enroll(options, &positional)
}

/// Run the enrollment an `enroll` invocation parsed to.
fn run_enroll(mut options: enroll::Options, positional: &[String]) -> Result<ExitCode, Refusal> {
    // The card's PIN, the database password and whatever a plugin asks come
    // after the slow work has started, so echo is held off from here.
    let _held = hold_terminal();
    let workspace = workspace()?;
    // `--store-database` names a database independently of
    // `flake.safix.keepassxc.database`, on the same file by a different route,
    // so the declared composite-key factors are read off `workspace.keepassxc()`
    // and applied here rather than through a second declaration on this flag.
    if options.mirror.database.is_some() {
        let mirror = workspace.keepassxc()?;
        options.mirror.yubikey.clone_from(&mirror.yubikey);
        options.mirror.key_file.clone_from(&mirror.key_file);
    }
    let user = match positional {
        [] => workspace.default_user()?,
        [user] => user.clone(),
        _ => {
            return Err(Refusal::Usage {
                form: grammar::ENROLL.form,
            });
        }
    };
    options.session_leader = card_session_leader();

    let outcome = enroll::run(
        &workspace,
        &Terminal,
        &mut prompt::Prompted,
        &user,
        &options,
    )?;
    // Non-zero for an enrollment that did not end, which is what an outstanding
    // proof is. Nothing was undone and the report says so, so this is a status a
    // script can act on rather than a failure to clean up after.
    Ok(if outcome.proven {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// The plugin form's request, refused when the card's flags came with it or
/// `--plugin` did not.
///
/// The two forms share nothing but the person and the two acknowledgements.
fn enroll_plugin_form(
    options: &enroll::Options,
    plugin: enroll::plugin::Request,
) -> Result<enroll::plugin::Request, Refusal> {
    let defaults = enroll::Options::default();
    let card_flags = options.serial.is_some()
        || options.slot.is_some()
        || options.mirror.database.is_some()
        || !options.store_pin
        || options.mirror.mirror
        || options.pin_policy != defaults.pin_policy
        || options.touch_policy != defaults.touch_policy;
    if plugin.plugin.is_empty() || card_flags {
        return Err(Refusal::Usage {
            form: grammar::ENROLL.form,
        });
    }
    Ok(plugin)
}

/// The plugin form's valued flags.
const PLUGIN_FLAGS: [&str; 4] = [
    grammar::PLUGIN.spelling,
    grammar::IDENTITY.spelling,
    grammar::PLUGIN_RECIPIENT.spelling,
    grammar::ANCHOR.spelling,
];

/// Record one of [`PLUGIN_FLAGS`].
fn plugin_flag(plugin: &mut enroll::plugin::Request, word: &str, value: &str) {
    let value = value.to_owned();
    match word {
        word if word == grammar::PLUGIN.spelling => plugin.plugin = value,
        word if word == grammar::IDENTITY.spelling => plugin.identity = Some(value.into()),
        word if word == grammar::PLUGIN_RECIPIENT.spelling => plugin.recipient = Some(value),
        _ => plugin.anchor = Some(value),
    }
}

/// One subject into or out of one group's declared membership.
///
/// Two positionals in one order and no flags, because the two acts are the whole
/// of the verb: an operator who has to remember which of `add` and `remove` takes
/// a flag is an operator who gets it wrong on the one that narrows an audience.
fn group_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::GROUP.form;
    let act = match arguments.split_first() {
        Some((word, _)) if word == "add" => group::Act::Add,
        Some((word, _)) if word == "remove" => group::Act::Remove,
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    let [_, group, subject] = arguments else {
        return Err(Refusal::Usage { form: FORM });
    };

    let workspace = workspace()?;
    group::run(&workspace, &Terminal, act, group, subject)?;
    Ok(ExitCode::SUCCESS)
}

/// Re-mint a value because of its age: one entry, or everything due.
///
/// `--due` is the bulk form and takes an optional user; the named form takes
/// the same `[<user>] <name>` positional grammar every other per-entry verb
/// takes. The two are one verb because they act on one thing — a deadline —
/// and a second verb for the bulk case would be a second place the deadline is
/// computed.
fn exposure_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let usage = || Refusal::Usage {
        form: grammar::ROTATE.form,
    };
    if json::requested() {
        return Err(usage());
    }
    let _held = hold_terminal();
    let ws = discover(true)?;
    if arguments
        .first()
        .is_some_and(|s| s == grammar::ACCEPT_EXPOSURE.spelling)
    {
        let (user, name, reason) = match arguments {
            [_, name, flag, reason] if flag == grammar::REASON.spelling => {
                (ws.default_user()?, name, reason)
            }
            [_, user, name, flag, reason] if flag == grammar::REASON.spelling => {
                (user.clone(), name, reason)
            }
            _ => return Err(usage()),
        };
        safix_core::exposure::accept(&ws, &Terminal, &user, name, reason)?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut options = generate::Options::default();
    for argument in arguments {
        match argument.as_str() {
            word if word == grammar::EXPOSED.spelling => {}
            word if word == grammar::YES.spelling => options.assume_yes = true,
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                options.allow_disk_staging = true;
            }
            _ => return Err(usage()),
        }
    }
    let status = rotate::exposed(&ws, &Terminal, &mut prompt::Prompted, options)?;
    Ok(abort::exit_code(status))
}

fn rotate_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    use safix_core::service_rotation::Decision;
    const FORM: &str = grammar::ROTATE.form;
    if arguments
        .iter()
        .any(|word| word == grammar::EXPOSED.spelling || word == grammar::ACCEPT_EXPOSURE.spelling)
    {
        return exposure_command(arguments);
    }

    let mut offline = false;
    let mut options = generate::Options::default();
    let mut bulk = false;
    let mut dry_run = false;
    let mut decision = None;
    let mut notify = None;
    let mut deploy = false;
    let mut push = false;
    let mut rest = arguments;
    while let Some((first, tail)) = rest.split_first() {
        match first.as_str() {
            word if word == grammar::DUE.spelling => bulk = true,
            word if word == grammar::OFFLINE.spelling => offline = true,
            word if word == grammar::ROTATE_DEPLOY.spelling => deploy = true,
            word if word == grammar::PUSH.spelling => push = true,
            word if word == grammar::HOST_NOTIFY.spelling && notify.is_none() => {
                let Some((json, more)) = tail.split_first() else {
                    return Err(Refusal::Usage { form: FORM });
                };
                notify = Some(scheduled::parse(json)?);
                rest = more;
                continue;
            }
            word if word == grammar::RETIRE.spelling && decision.is_none() => {
                decision = Some(Decision::Retire);
            }
            word if word == grammar::ABANDON.spelling && decision.is_none() => {
                decision = Some(Decision::Abandon);
            }
            word if word == grammar::DRY_RUN.spelling => dry_run = true,
            word if word == grammar::YES.spelling => options.assume_yes = true,
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                options.allow_disk_staging = true;
            }
            flag if flag.starts_with("--") => return Err(Refusal::Usage { form: FORM }),
            _ => break,
        }
        rest = tail;
    }
    if notify.is_some() && (!bulk || dry_run)
        || push && !deploy
        || deploy && (dry_run || decision.is_some())
    {
        return Err(Refusal::Usage { form: FORM });
    }

    let retire = decision == Some(Decision::Retire);
    if (offline && !retire)
        || decision.is_some()
            && (bulk || dry_run || (!retire && options.assume_yes) || options.allow_disk_staging)
    {
        return Err(Refusal::Usage { form: FORM });
    }
    // A listing takes none of a minting run's flags, and a minting run prints
    // no document: one printed after a partial rotation would be a partial
    // report.
    if dry_run {
        let only = match rest {
            [] if bulk && !options.assume_yes && !options.allow_disk_staging => None,
            [user] if bulk && !options.assume_yes && !options.allow_disk_staging => {
                Some(user.as_str())
            }
            _ => return Err(Refusal::Usage { form: FORM }),
        };
        let plan = rotate::plan(&workspace()?, only)?;
        if json::requested() {
            json::emit(&json::rotate::Document::new(&plan));
        } else {
            crate::output::err!("{}", json::rotate::prose(&plan));
        }
        return Ok(ExitCode::SUCCESS);
    }
    if json::requested() && !retire && (!deploy || bulk) {
        return Err(Refusal::Usage { form: FORM });
    }

    // A re-minted generator's hidden prompts come after the evaluation, so echo
    // is held off from here.
    let _held = hold_terminal();
    if bulk {
        let only = match rest {
            [] => None,
            [user] => Some(user.as_str()),
            _ => return Err(Refusal::Usage { form: FORM }),
        };
        return scheduled::due(only, options, notify.as_deref(), deploy, push);
    }
    rotate_named(rest, options, decision, offline, deploy, push)
}

fn rotate_named(
    rest: &[String],
    options: generate::Options,
    decision: Option<safix_core::service_rotation::Decision>,
    offline: bool,
    deploy: bool,
    push: bool,
) -> Result<ExitCode, Refusal> {
    use safix_core::service_rotation::{Decision, rollout};

    const FORM: &str = grammar::ROTATE.form;
    let workspace = discover(true)?;

    let (user, name) = match rest {
        [name] => (workspace.default_user()?, name.clone()),
        [user, name] => (user.clone(), name.clone()),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    if decision == Some(Decision::Retire) {
        return retire_command(&workspace, &user, &name, offline, options.assume_yes);
    }
    if deploy {
        let report = rollout::named(
            &workspace,
            &Terminal,
            &mut prompt::Prompted,
            &user,
            &name,
            options,
        )?;
        if push {
            rollout::push(&workspace)?;
        }
        if json::requested() {
            json::emit(&json::rotate::Deployment {
                envelope: json::Envelope::new("rotate-deploy/1", true),
                result: report,
            });
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(action) = decision {
        safix_core::service_rotation::decide(&workspace, &Terminal, &user, &name, action)?;
        return Ok(ExitCode::SUCCESS);
    }
    let status = rotate::one(
        &workspace,
        &Terminal,
        &mut prompt::Prompted,
        &user,
        &name,
        options,
    )?;
    Ok(abort::exit_code(status))
}

fn retire_command(
    workspace: &Workspace,
    user: &str,
    name: &str,
    offline: bool,
    yes: bool,
) -> Result<ExitCode, Refusal> {
    use safix_core::generate::Interaction;
    use safix_core::service_rotation::{self, Decision, rollout};
    let groups = rollout::advisory(workspace, &Terminal, user, name, offline);
    if !groups.stale.is_empty() {
        crate::output::errln!("Services using the old credential will lose access.");
    }
    for (label, items) in [
        ("Current with completed actions", &groups.current),
        ("Old value or unfinished restart", &groups.stale),
        ("Not checked", &groups.unchecked),
    ] {
        crate::output::err!("{label}:");
        if items.is_empty() {
            crate::output::err!(" none");
        }
        for item in items {
            crate::output::err!(" {}", crate::output::inline(item));
        }
        crate::output::errln!();
    }
    let agreed = yes
        || !std::io::stdin().is_terminal()
        || Interaction::confirm(
            &mut prompt::Prompted,
            "Retire the previous credential? [y/N] ",
        )?;
    let mut refusal = None;
    let outcome = if agreed {
        match service_rotation::decide(workspace, &Terminal, user, name, Decision::Retire) {
            Ok(()) => "retired",
            Err(error) if json::requested() && safix_core::scratch::interrupted().is_none() => {
                let err = Refusal::from(error);
                reporter::report(&err);
                refusal = Some(json::RefusalDocument::of(&err).code);
                "refused"
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        "declined"
    };
    let ok = outcome == "retired";
    if json::requested() {
        json::emit(&json::rotate::Retirement {
            envelope: json::Envelope::new("rotate-retire/1", ok),
            result: json::rotate::Decision {
                groups,
                outcome,
                refusal,
            },
        });
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Assign or remove the rotation policy one entry's declaration names.
///
/// Two positionals after `set` and one after `unset`, and no flags, for the
/// reason `group`'s two acts carry none: the act is the whole of the verb.
fn rotation_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::ROTATION.form;
    let workspace = workspace()?;
    let (act, user, name) = match arguments {
        [word, user, name, policy] if word == "set" => {
            (rotate::Act::Set(policy.clone()), user.clone(), name.clone())
        }
        [word, user, name] if word == "unset" => (rotate::Act::Unset, user.clone(), name.clone()),
        _ => return Err(Refusal::Usage { form: FORM }),
    };
    rotate::scaffold(&workspace, &Terminal, &act, &user, &name)?;
    Ok(ExitCode::SUCCESS)
}

/// A machine's own ed25519 host key, seeded before its first activation:
/// written straight to `--directory DIR`, or probed and then written over
/// ssh to `--to ADDRESS`.
///
/// Flags are read in any order and around the one positional, the way
/// `enroll`'s are — `--directory` and `--to` name the two write modes and
/// are mutually exclusive, and naming neither or both is the same usage
/// refusal.
fn upload_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::UPLOAD.form;

    let mut directory: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut to: Option<String> = None;
    let mut force = false;
    let mut allow_disk_staging = false;
    let mut positional: Vec<String> = Vec::new();
    let mut rest = arguments;

    while let Some((first, tail)) = rest.split_first() {
        let valued = |sink: &mut Option<String>| match tail.split_first() {
            Some((value, after)) => {
                *sink = Some(value.clone());
                Ok(after)
            }
            None => Err(Refusal::OptionNeedsValue {
                option: first.clone(),
            }),
        };
        match first.as_str() {
            word if word == grammar::DIRECTORY.spelling => rest = valued(&mut directory)?,
            word if word == grammar::IDENTITY.spelling => rest = valued(&mut identity)?,
            word if word == grammar::TO.spelling => rest = valued(&mut to)?,
            word if word == grammar::FORCE.spelling => {
                force = true;
                rest = tail;
            }
            word if word == grammar::ALLOW_DISK_STAGING.spelling => {
                allow_disk_staging = true;
                rest = tail;
            }
            "--" => {
                positional.extend(tail.iter().cloned());
                rest = &[];
            }
            option if option.starts_with('-') => {
                return Err(Refusal::UnknownOption {
                    option: option.to_owned(),
                });
            }
            _ => {
                positional.push(first.clone());
                rest = tail;
            }
        }
    }

    let [machine] = positional.as_slice() else {
        return Err(Refusal::Usage { form: FORM });
    };
    let target = match (directory, to) {
        (Some(dir), None) if !allow_disk_staging => upload::Target::Directory(PathBuf::from(dir)),
        (None, Some(address)) => upload::Target::Remote(address),
        _ => return Err(Refusal::Usage { form: FORM }),
    };

    let workspace = workspace()?;
    upload::run(
        &workspace,
        &Terminal,
        machine,
        &target,
        &upload::Options {
            identity: identity.map(PathBuf::from),
            force,
            allow_disk_staging,
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

/// The completion script for one shell, on standard output.
///
/// `--candidates` never reaches here: [`run`] answers it before the global
/// options and the help scan read words that belong to the line being
/// completed.
fn completions_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let [shell] = arguments else {
        return Err(Refusal::Usage {
            form: grammar::COMPLETIONS.form,
        });
    };
    let script = complete::script(shell).ok_or(Refusal::Usage {
        form: grammar::COMPLETIONS.form,
    })?;
    crate::output::out!("{script}");
    Ok(ExitCode::SUCCESS)
}

/// `safix provider`: the secretspec endpoint, or one of the words that set
/// it up.
fn provider_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    use safix_core::provider::{claim, roots};
    match arguments {
        [] => {
            if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
                return Err(Error::ProviderOnTerminal.into());
            }
            // Nothing reaches standard error from here on, including what a
            // decrypting child inherits: the protocol's diagnostics channel is
            // the error kind, and a child's text could name a path or a value.
            if let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") {
                let _ = rustix::stdio::dup2_stderr(&null);
            }
            abort::note_blocking_stdout();
            if let Err(cause) =
                safix_core::provider::serve(std::io::stdin(), std::io::stdout().lock())
            {
                crate::output::ended(&cause);
            }
            Ok(ExitCode::SUCCESS)
        }
        [word] if word == "register" => {
            let directory = claim::directory().ok_or(Refusal::Usage {
                form: grammar::PROVIDER.form,
            })?;
            let executable = invocation_path().ok_or(Refusal::Usage {
                form: grammar::PROVIDER.form,
            })?;
            match claim::register_in(&directory, &executable)? {
                claim::Registered::Written(path) => {
                    Terminal.write(&format!("registered {}\n", path.display()));
                }
                claim::Registered::Unchanged(path) => {
                    Terminal.write(&format!("already registered: {}\n", path.display()));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        [word, directory] if word == "allow" || word == "revoke" => {
            let location = roots::location().ok_or(Refusal::Usage {
                form: grammar::PROVIDER.form,
            })?;
            let directory = std::path::Path::new(directory);
            let message = if word == "allow" {
                match roots::allow_at(&location, directory)? {
                    (root, true) => format!("allowed {}\n", root.display()),
                    (root, false) => format!("already allowed: {}\n", root.display()),
                }
            } else {
                match roots::revoke_at(&location, directory)? {
                    (root, true) => format!("revoked {}\n", root.display()),
                    (root, false) => format!("not on the list: {}\n", root.display()),
                }
            };
            Terminal.write(&message);
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(Refusal::Usage {
            form: grammar::PROVIDER.form,
        }),
    }
}

/// The path this command was invoked by, made absolute but not canonicalized,
/// so a claim names `/run/current-system/sw/bin/safix` rather than the store
/// path a profile switch replaces: as given when it holds a slash, else the
/// first match on `PATH`.
fn invocation_path() -> Option<std::path::PathBuf> {
    let invoked = std::path::PathBuf::from(std::env::args_os().next()?);
    if invoked.as_os_str().as_encoded_bytes().contains(&b'/') {
        return std::path::absolute(&invoked).ok();
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|directory| directory.join(&invoked))
            .find(|candidate| candidate.is_absolute() && candidate.is_file())
    })
}

/// One manifest's entries installed, as an activation runs it.
///
/// The three flags are read in any order around the one positional, which is
/// the manifest. `NIXOS_ACTION=dry-activate` implies `--dry-run` and the
/// ownership forcing `--ignore-passwd` performs, because a dry activation
/// runs as whatever the switch runs as and must not change the store.
fn install_command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    const FORM: &str = grammar::INSTALL.form;
    if let [action, rest @ ..] = arguments
        && action == grammar::RETIRE.spelling
    {
        let user = match rest {
            [] => false,
            [flag] if flag == grammar::USER_SCOPE.spelling => true,
            _ => return Err(Refusal::Usage { form: FORM }),
        };
        if !install::dry_activation_requested() {
            install::retire(user)?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    let mut options = install::Options::default();
    let mut manifest: Option<String> = None;

    for argument in arguments {
        match argument.as_str() {
            word if word == grammar::IGNORE_PASSWD.spelling => options.ignore_passwd = true,
            word if word == grammar::DRY_RUN.spelling => options.dry_run = true,
            word if word == grammar::MANAGED.spelling => options.managed = true,
            other => {
                if let Some(named) = other.strip_prefix(grammar::CHECK_MODE.spelling) {
                    // The usage form rather than an unknown-option refusal:
                    // the option is known and its value is not, and the form
                    // is where the accepted spellings are written down
                    // once.
                    options.check_mode =
                        install::CheckMode::parse(named).ok_or(Refusal::Usage { form: FORM })?;
                } else if (other.starts_with('-') && other != "-") || manifest.is_some() {
                    return Err(Refusal::Usage { form: FORM });
                } else {
                    manifest = Some(other.to_owned());
                }
            }
        }
    }

    let Some(manifest) = manifest else {
        return Err(Refusal::Usage { form: FORM });
    };
    if manifest == "-" && options.check_mode != install::CheckMode::Signed {
        return Err(Refusal::Usage { form: FORM });
    }

    if install::dry_activation_requested() {
        options.dry_run = true;
        options.ignore_passwd = true;
    }

    install::run(Path::new(&manifest), &options, &Terminal)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::{VERBS, grammar, usage};

    #[test]
    fn every_supported_verb_is_discoverable_in_help() {
        for verb in VERBS {
            assert!(
                usage::SCAFFOLD.contains(&format!("safix {}", verb.grammar.name)),
                "help omits supported command {}",
                verb.grammar.name
            );
        }
    }

    /// The declarations a lone argument is read against.
    ///
    /// `alice` is a declared user and also the name of an entry she holds,
    /// which is the collision the rule resolves in the user's favour.
    fn declarations() -> safix_core::model::Placements {
        use safix_core::model::{Origin, Placement, Placements};
        let placement = |file: &str| Placement {
            file: file.to_owned(),
            format: safix_core::ciphertext::Format::Yaml,
            key: "value".to_owned(),
            origin: Origin::Private,
            owner: "alice".to_owned(),
            shared: false,
            generator: None,
            public: None,
            statement: None,
            definition_record: "records/alice/one".to_owned(),
            stamp_record: "records/alice/one.stamps".to_owned(),
            logical_file: None,
            logical_key: None,
            logical_public: None,
            logical_record: None,
            logical_stamp: None,
            audience_record: None,
            logical_audience: None,
            rotation: None,
            expires: None,
            needed_for: safix_core::install::Phase::Services,
            accept_unencrypted_boot: false,
            delivery: safix_core::install::Delivery::Link,
            intermediary: false,
            fallback: Vec::new(),
            restart_units: Vec::new(),
            reload_units: Vec::new(),
            recoverable_by: Vec::new(),
        };
        let mut held = std::collections::BTreeMap::new();
        held.insert("alice".to_owned(), placement("secrets/alice.yaml"));
        held.insert("grafana-token".to_owned(), placement("secrets/alice.yaml"));
        let mut users = std::collections::BTreeMap::new();
        users.insert("alice".to_owned(), held);
        Placements(users)
    }

    /// The argument list, as the verbs receive it.
    fn words(arguments: &[&str]) -> Vec<String> {
        arguments.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn no_argument_picks_for_the_default_user() {
        let given = words(&[]);
        assert!(matches!(
            super::grammar(&declarations(), &given),
            super::Grammar::PickForDefault
        ));
    }

    #[test]
    fn a_lone_argument_naming_a_user_picks_for_that_user() {
        let given = words(&["alice"]);
        assert!(matches!(
            super::grammar(&declarations(), &given),
            super::Grammar::PickFor("alice")
        ));
    }

    #[test]
    fn a_lone_argument_naming_no_user_is_an_entry() {
        let given = words(&["grafana-token"]);
        assert!(matches!(
            super::grammar(&declarations(), &given),
            super::Grammar::NamedForDefault("grafana-token")
        ));
    }

    /// The collision is reachable by naming both.
    #[test]
    fn an_entry_whose_name_is_a_persons_is_reached_by_naming_both() {
        let given = words(&["alice", "alice"]);
        assert!(matches!(
            super::grammar(&declarations(), &given),
            super::Grammar::Named("alice", "alice")
        ));
    }

    #[test]
    fn a_third_argument_is_a_usage_refusal() {
        let given = words(&["alice", "alice", "extra"]);
        assert!(matches!(
            super::grammar(&declarations(), &given),
            super::Grammar::Unusable
        ));
    }

    /// Every target keyword the dispatch accepts is named by both forms.
    ///
    /// The failure this exists for: a keyword added to
    /// [`parse_dispatch`](super::parse_dispatch) and not to `usage::SYNC`
    /// leaves the help and the dispatch disagreeing — `safix sync pass`
    /// converges a target the page never mentions, and nothing else in the
    /// tree reads both. The accepted set is derived from the parser rather
    /// than written out here, so a keyword the parser learns is one this test
    /// starts demanding of the page.
    #[test]
    fn every_target_keyword_the_dispatch_accepts_is_in_both_forms() {
        let mut accepted = Vec::new();
        for word in safix_core::bridge::RESERVED_MAPPING_WORDS {
            let given = words(&[word]);
            let Ok(dispatch) = super::parse_dispatch("sync", "form", &given) else {
                continue;
            };
            if dispatch.target.is_some() {
                accepted.push(word);
            }
        }
        assert!(
            accepted.len() >= 4,
            "the dispatch accepts {} target keywords, which is fewer than the \
             targets that exist: {accepted:?}",
            accepted.len()
        );
        for word in accepted {
            assert!(
                usage::AUDIT.contains(word),
                "`audit {word}` is dispatchable and usage::AUDIT never names it"
            );
            assert!(
                usage::SYNC.contains(word),
                "`sync {word}` is dispatchable and usage::SYNC never names it"
            );
        }
    }

    /// The verbs dispatch reads are the verbs the grammar lists, in its order.
    ///
    /// `grammar::ALL` is what the integration suite reads to build an accepted
    /// invocation per form, so a verb dispatched here and missing there is a verb
    /// whose flags nothing proves the parser accepts.
    #[test]
    fn the_verbs_are_the_grammar_list() {
        let dispatched: Vec<&str> = VERBS.iter().map(|verb| verb.grammar.name).collect();
        let listed: Vec<&str> = grammar::ALL.iter().map(|entry| entry.name).collect();
        assert_eq!(dispatched, listed);
    }

    /// Every string literal in `main.rs` that spells a flag.
    ///
    /// A literal opening with one or two dashes followed by a letter or a digit.
    /// The bare `"--"` separator and the `"-"` prefix test are not spellings.
    fn spelled_flags(source: &str) -> Vec<String> {
        let mut found = Vec::new();
        let bytes = source.as_bytes();
        for (at, window) in bytes.windows(4).enumerate() {
            let [quote, first, second, third] = window else {
                continue;
            };
            let spells = *quote == b'"'
                && *first == b'-'
                && (second.is_ascii_alphanumeric()
                    || (*second == b'-' && third.is_ascii_alphanumeric()));
            if !spells {
                continue;
            }
            let rest = source.get(at.saturating_add(1)..).unwrap_or_default();
            found.push(rest.split('"').next().unwrap_or_default().to_owned());
        }
        found
    }

    /// No verb recognises a flag the grammar does not spell.
    ///
    /// A parser matching a literal of its own would accept a flag completion
    /// never offers and the checks below never compare against the help.
    #[test]
    fn no_flag_is_spelled_outside_the_grammar() {
        let spelled = spelled_flags(include_str!("main.rs"));
        assert!(
            spelled.is_empty(),
            "main.rs spells these flags itself rather than through grammar.rs: {spelled:?}"
        );
    }

    /// The scan finds what it is looking for.
    #[test]
    fn the_flag_scan_sees_a_spelled_flag() {
        let source = concat!(
            "match word { \"",
            "-",
            "-",
            "force",
            "\" => {}, \"--\" => {} }"
        );
        assert_eq!(spelled_flags(source), vec![format!("{}{}", "--", "force")]);
    }

    /// Every fixed word a flag value or a slot can take.
    fn fixed_words(kind: Option<grammar::Kind>) -> &'static [&'static str] {
        match kind {
            Some(grammar::Kind::Words(words)) => words,
            _ => &[],
        }
    }

    /// Whether a spelling or a fixed word is inert in every shell completion
    /// inserts it into.
    fn inert(word: &str) -> bool {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_=.@+-".contains(c))
    }

    /// The table, each verb's usage form and its help say the same thing.
    #[test]
    fn table_form_and_help_agree() {
        for verb in VERBS {
            let entry = verb.grammar;
            // Each alternative of the usage form, which a `safix::usage`
            // refusal prints, is spelled word for word in the help's synopsis,
            // the block before its first blank line, however that block wraps.
            let synopsis = verb
                .help
                .split("\n\n")
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for alternative in entry
                .form
                .split(" | ")
                .filter(|piece| piece.split(' ').next() == Some(entry.name))
            {
                let spelled = alternative.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(
                    format!("{synopsis} ").contains(&format!("safix {spelled} ")),
                    "the usage form of `{}` gives `safix {spelled}` and its help's synopsis does not",
                    entry.name
                );
            }
            assert!(
                usage::SCAFFOLD
                    .lines()
                    .any(|line| line.contains(entry.summary)),
                "the help's verb list does not give `{}` its summary {:?}",
                entry.name,
                entry.summary
            );
            let mut tabled: Vec<&str> = Vec::new();
            for form in entry.forms {
                for flag in form.flags.iter().filter(|flag| flag.offered) {
                    let bare = flag.spelling.trim_end_matches('=');
                    tabled.push(bare);
                    assert!(
                        entry.form.contains(bare),
                        "`{}` is tabled for `{}` and its usage form omits it",
                        flag.spelling,
                        entry.name
                    );
                    assert!(
                        verb.help.contains(bare),
                        "`{}` is tabled for `{}` and its help omits it",
                        flag.spelling,
                        entry.name
                    );
                    assert!(inert(flag.spelling), "`{}` is not inert", flag.spelling);
                    // A value list may be written out once, in the help of a
                    // sibling verb sharing the flag: `audit` and `sync` share
                    // `--direction` and only `sync -h` lists its values.
                    for word in fixed_words(flag.value) {
                        assert!(
                            VERBS.iter().any(|other| other.help.contains(word)
                                || other.grammar.form.contains(word)),
                            "`{} {word}` is tabled for `{}` and no help names it",
                            flag.spelling,
                            entry.name
                        );
                        assert!(inert(word), "`{word}` is not inert");
                    }
                }
                for slot in form.slots {
                    for word in fixed_words(Some(*slot)) {
                        assert!(
                            entry.form.contains(word),
                            "`{word}` is tabled for `{}` and its usage form omits it",
                            entry.name
                        );
                        assert!(inert(word), "`{word}` is not inert");
                    }
                }
            }
            for token in entry
                .form
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            {
                if token.starts_with("--") && token.len() > 2 {
                    assert!(
                        tabled.contains(&token),
                        "the usage form of `{}` names `{token}` and the table does not hold it",
                        entry.name
                    );
                }
            }
        }
        // The options that take a value are the ones the help documents;
        // `-h`, `--help` and `--version` are what reach the help at all.
        for flag in grammar::GLOBALS.iter().filter(|flag| flag.value.is_some()) {
            assert!(
                usage::SCAFFOLD.contains(flag.spelling),
                "the global option `{}` is not in the help",
                flag.spelling
            );
        }
        for target in grammar::TARGETS {
            assert!(inert(target), "`{target}` is not inert");
        }
    }

    /// Completion offers, and both helps list, every target the command line
    /// reads, in the order a bare run reaches them.
    #[test]
    fn every_registered_target_is_offered_and_documented() {
        let registered: Vec<&str> = ["clan", "keepassxc", "pass", "bitwarden", "1password"]
            .into_iter()
            .chain(
                safix_core::target_report::StoreTarget::ALL
                    .iter()
                    .map(|target| target.word()),
            )
            .collect();
        assert_eq!(grammar::TARGETS, registered);
        for (verb, help) in [("sync", usage::SYNC), ("audit", usage::AUDIT)] {
            let listed: Vec<&str> = help
                .split_once("the targets \u{2500}\u{2500}\n")
                .unwrap()
                .1
                .lines()
                .take_while(|line| !line.is_empty())
                .filter_map(|line| line.strip_prefix("  ")?.split(' ').next())
                .filter(|word| !word.is_empty())
                .collect();
            assert_eq!(listed, registered, "safix {verb} -h");
        }
    }
}
