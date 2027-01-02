//! Commands that deliver and install ciphertext without a Nix activation.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use super::{Refusal, Terminal, grammar, prompt, workspace};
use super::{json, output};
use safix_core::generate::Interaction as _;
use safix_core::host::deploy::{self, Machine, Status, Targets};
use safix_core::host::{self, Action, Destination, Setup};
use serde::Serialize;

type Outcome = Result<ExitCode, Refusal>;

struct Args<'a> {
    words: Vec<&'a str>,
    flags: BTreeMap<&'a str, &'a str>,
    form: &'static str,
}

impl<'a> Args<'a> {
    fn parse(input: &'a [String], form: &'static str) -> Result<Self, Refusal> {
        let mut args = Self {
            words: Vec::new(),
            flags: BTreeMap::new(),
            form,
        };
        let mut words = input.iter().map(String::as_str);
        while let Some(word) = words.next() {
            let value = match word {
                "--output" | "--from" | "--to" | "--machine" | "--initrd-identity"
                | "--sealed-initrd-identity" | "--rotate"
                | "--notify" | "--fetch" | "--every" | "--max-age" | "--credential-file"
                | "--user-store" | "--trusted-roster" | "--tag" | "--jobs" => words
                    .next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .ok_or_else(|| Refusal::OptionNeedsValue {
                        option: word.into(),
                    })?,
                "--user"
                | "--all"
                | "--status"
                | "--changed"
                | "--rollback-on-failure"
                | "--due"
                | "--keep-going"
                | "--dry-run"
                | "--forget"
                | "--yes"
                | "--generate-key"
                | "--generate"
                | "--replace"
                | "--accept-unencrypted-identity"
                | "--allow-disk-staging"
                | "--allow-disk-store" => "",
                "--" => {
                    args.words.extend(words);
                    break;
                }
                unknown if unknown.starts_with('-') => {
                    return Err(Refusal::UnknownOption {
                        option: unknown.into(),
                    });
                }
                _ => {
                    args.words.push(word);
                    continue;
                }
            };
            if args.flags.insert(word, value).is_some() {
                return Err(args.usage());
            }
        }
        Ok(args)
    }

    fn usage(&self) -> Refusal {
        Refusal::Usage { form: self.form }
    }
    fn flag(&mut self, flag: &str) -> bool {
        self.flags.remove(flag).is_some()
    }
    fn required(&mut self, flag: &str) -> Result<&'a str, Refusal> {
        self.flags.remove(flag).ok_or_else(|| self.usage())
    }
    fn machine(&mut self, user: bool) -> Option<&'a str> {
        if user {
            self.flags.remove("--machine")
        } else {
            None
        }
    }
    fn finish(&self) -> Result<(), Refusal> {
        if self.flags.is_empty() {
            Ok(())
        } else {
            Err(self.usage())
        }
    }
}

pub(super) fn bundle(input: &[String]) -> Outcome {
    let mut args = Args::parse(input, grammar::BUNDLE.form)?;
    let user = args.flag("--user");
    let machine = args.machine(user);
    let output = Path::new(args.required("--output")?);
    let all = args.flag("--all");
    args.finish()?;
    if all && !user && args.words.is_empty() {
        host::publish(&workspace()?, output)?;
        return Ok(ExitCode::SUCCESS);
    }
    if all {
        return Err(args.usage());
    }
    let destination = Destination::Directory(output);
    let [subject] = args.words.as_slice() else {
        return Err(args.usage());
    };
    host::deliver(
        &workspace()?,
        subject,
        machine,
        user,
        destination,
        &Terminal,
    )?;
    Ok(ExitCode::SUCCESS)
}
pub(super) fn sign(subject: &str, machine: Option<&str>, user: bool, full: bool) -> Outcome {
    if std::iter::once(subject)
        .chain(machine)
        .any(|name| name.is_empty() || name.starts_with('-'))
    {
        return Err(Refusal::Usage {
            form: grammar::SIGN.form,
        });
    }
    host::sign(&workspace()?, subject, machine, user, full, &Terminal)?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    planned: usize,
    installed: usize,
    failed: usize,
    not_acknowledged: usize,
    not_started: usize,
    skipped: usize,
    #[serde(skip)]
    groups: BTreeMap<&'static str, Vec<String>>,
}

impl Summary {
    fn finish(&mut self, machine: &Machine) {
        let (count, label) = match machine.status {
            Status::Planned => (&mut self.planned, "planned"),
            Status::Installed => (&mut self.installed, "installed"),
            Status::Failed => (&mut self.failed, "failed"),
            Status::Unreachable => (&mut self.failed, "unreachable"),
            Status::NotAcknowledged => (&mut self.not_acknowledged, "not acknowledged"),
            Status::NotStarted => (&mut self.not_started, "not started"),
            Status::Skipped => (&mut self.skipped, "skipped"),
        };
        *count = count.saturating_add(1);
        if !json::requested() {
            let name = safix_core::terminal::inline(&machine.name);
            if let Some(changes) = &machine.changes {
                output::err!("{changes}");
            }
            let mut detail = machine.reason.unwrap_or_default().to_owned();
            if machine.status == Status::Planned {
                detail = machine.outputs.join(", ");
                if machine.needs_approval {
                    detail.push_str(" (deploy will ask for approval)");
                }
            }
            output::outln!(
                "{}: {label}{}{}",
                name,
                if detail.is_empty() { "" } else { ": " },
                safix_core::terminal::inline(&detail)
            );
            self.groups.entry(label).or_default().push(name);
        }
    }
}

#[derive(Serialize)]
struct Report {
    #[serde(flatten)]
    envelope: json::Envelope,
    machines: Vec<Machine>,
    summary: Summary,
}

#[derive(Serialize)]
struct Fleet {
    #[serde(flatten)]
    envelope: json::Envelope,
    machines: Vec<deploy::Comparison>,
}

impl Fleet {
    fn new(machines: Vec<deploy::Comparison>) -> Self {
        let ok = machines.iter().all(|m| m.status == deploy::State::Current);
        Self {
            envelope: json::Envelope::new("deploy-status/1", ok),
            machines,
        }
    }
}

fn comparisons(machines: Vec<deploy::Comparison>) -> ExitCode {
    let report = Fleet::new(machines);
    if json::requested() {
        json::emit(&report);
    } else {
        for machine in report.machines {
            let status = match machine.status {
                deploy::State::Current => "current",
                deploy::State::Behind => "behind",
                deploy::State::Ahead => "ahead",
                deploy::State::Unreachable => "unreachable",
                deploy::State::Unhealthy => "unhealthy",
                deploy::State::Unknown => "unknown",
            };
            let name = safix_core::terminal::inline(&machine.name);
            if let Some(reason) = machine.reason {
                output::outln!("{name}: {status} ({reason})");
            } else {
                output::outln!("{name}: {status}");
            }
            match machine.values {
                Some(deploy::Values::Current) => output::outln!(
                    "{name}: values current; the system configuration is not compared"
                ),
                Some(deploy::Values::WaitingForRebuild { entries }) => {
                    let names = entries.into_iter().collect::<Vec<_>>().join(", ");
                    output::outln!(
                        "{name}: waiting for a rebuild: {}",
                        safix_core::terminal::inline(&names)
                    );
                }
                Some(deploy::Values::Unknown { reason }) => {
                    output::outln!("{name}: values unknown: {reason}")
                }
                None => {}
            }
        }
    }
    if report.envelope.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

pub(super) fn deploy(input: &[String]) -> Outcome {
    let mut args = Args::parse(input, grammar::DEPLOY.form)?;
    let user = args.flag("--user");
    let machine = args.machine(user);
    let to = args.flags.remove("--to");
    let all = args.flag("--all");
    let tag = args.flags.remove("--tag");
    let dry_run = args.flag("--dry-run");
    let keep_going = args.flag("--keep-going");
    let status = args.flag("--status");
    let changed = args.flag("--changed");
    let rollback = args.flag("--rollback-on-failure");
    if (status && (keep_going || dry_run))
        || ((status || dry_run) && (changed || rollback))
        || (user && (status || changed || rollback))
    {
        return Err(args.usage());
    }
    let mode = if status {
        deploy::Mode::Status
    } else if dry_run {
        deploy::Mode::Preview
    } else {
        deploy::Mode::Install { changed, rollback }
    };
    let jobs = args
        .flags
        .remove("--jobs")
        .unwrap_or("4")
        .parse()
        .map_err(|_| args.usage())?;
    args.finish()?;
    let targets = match (args.words.as_slice(), user, all, tag) {
        ([], false, true, _) | ([], false, false, Some(_)) if to.is_none() => Targets::All(tag),
        ([person], true, false, None) => Targets::User(person, machine, to),
        (names @ [_, ..], false, false, None) if to.is_none() || names.len() == 1 => {
            Targets::Named(names, to)
        }
        _ => return Err(args.usage()),
    };
    let progress: &dyn safix_core::progress::Progress = if json::requested() {
        &json::JsonTerminal
    } else {
        &Terminal
    };
    let deployment = deploy::prepare(&workspace()?, targets, mode, jobs, progress)?;
    if status {
        return Ok(comparisons(deployment.comparisons()));
    }
    let mut summary = Summary::default();
    let mut machines = Vec::new();
    super::abort::drain_transfers();
    deployment.run(jobs, keep_going, progress, |result| {
        summary.finish(&result);
        if json::requested() {
            machines.push(result);
        }
    });
    let interrupted = safix_core::scratch::interrupted();
    let ok = summary.failed == 0
        && summary.not_acknowledged == 0
        && summary.not_started == 0
        && interrupted.is_none();
    if json::requested() {
        json::emit(&Report {
            envelope: json::Envelope::new("deploy/1", ok),
            machines,
            summary,
        });
    } else {
        output::outln!(
            "{} planned, {} installed, {} failed, {} not acknowledged, {} not started, {} skipped",
            summary.planned,
            summary.installed,
            summary.failed,
            summary.not_acknowledged,
            summary.not_started,
            summary.skipped
        );
        if !ok {
            for (state, names) in &summary.groups {
                output::outln!("{state}: {}", names.join(", "));
            }
        }
    }
    if let Some(status) = interrupted {
        safix_core::scratch::cleanup();
        return Ok(super::abort::exit_code(status));
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[derive(Serialize)]
struct StatusReport {
    #[serde(flatten)]
    envelope: json::Envelope,
    #[serde(flatten)]
    state: host::HostStatus,
}

fn status(args: &Args<'_>, user: bool) -> Outcome {
    if args.words != ["status"] {
        return Err(args.usage());
    }
    args.finish()?;
    json::emit(&StatusReport {
        envelope: json::Envelope::new("host-status/1", true),
        state: host::status(user)?,
    });
    Ok(ExitCode::SUCCESS)
}

fn setup(args: &mut Args<'_>, user: bool, subject: String) -> Result<Action, Refusal> {
    let initrd_identity = args.flags.remove("--initrd-identity").map(Into::into);
    let sealed_initrd_identity = args.flags.remove("--sealed-initrd-identity").map(Into::into);
    if sealed_initrd_identity.is_some() && initrd_identity.is_some() {
        return Err(args.usage());
    }
    if initrd_identity.is_some() != args.flag("--accept-unencrypted-identity") {
        return Err(args.usage());
    }
    Ok(Action::Setup(Box::new(Setup {
        subject,
        machine: args.machine(user).map(str::to_owned),
        from: args.flags.remove("--from").map(Into::into),
        trusted_roster: args.flags.remove("--trusted-roster").map(str::to_owned),
        initrd_identity,
        sealed_initrd_identity,
        generate_key: args.flag("--generate-key"),
        rotation: args.flags.remove("--rotate").map(Into::into),
        notify: args
            .flags
            .remove("--notify")
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| safix_core::Error::InvalidNotification)?,
        fetch: args
            .flags
            .remove("--fetch")
            .map(|url| {
                host::Fetch::parse(
                    url,
                    args.flags.remove("--every"),
                    args.flags.remove("--max-age"),
                    args.flags.remove("--credential-file").map(Into::into),
                )
            })
            .transpose()?,
        allow_disk_staging: args.flag("--allow-disk-staging"),
        allow_disk_store: args.flag("--allow-disk-store"),
    })))
}

pub(super) fn host(input: &[String]) -> Outcome {
    let mut args = Args::parse(input, grammar::HOST_VERB.form)?;
    let user = args.flag("--user");
    if json::requested() {
        return status(&args, user);
    }
    let yes = matches!(args.words.first(), Some(&"setup" | &"remove")) && args.flag("--yes");
    let forget = args.words == ["trust"] && args.flag("--forget");
    let subject = args.words.get(1).map(|word| (*word).to_owned());
    let action = match args.words.as_slice() {
        ["seal-initrd", path] if !user => {
            let path = Path::new(*path);
            let generate = args.flag("--generate");
            let replace = args.flag("--replace");
            args.finish()?;
            let recipient = host::seal_initrd(path, generate, replace)?;
            output::outln!("{recipient}");
            return Ok(ExitCode::SUCCESS);
        }
        ["verify-initrd", path] if !user => {
            let path = Path::new(*path);
            let manifest = args.flags.remove("--from").map(Path::new);
            args.finish()?;
            let recipient = host::verify_initrd(path, manifest)?;
            output::outln!("{recipient}");
            return Ok(ExitCode::SUCCESS);
        }
        ["check-rotation"] if !user => {
            let disk = args.flag("--allow-disk-staging");
            args.finish()?;
            host::check_rotation(&workspace()?, disk)?;
            return Ok(ExitCode::SUCCESS);
        }
        [verb @ ("setup" | "remove" | "mount")]
            if !user && args.flags.contains_key("--user-store") =>
        {
            let operation = match *verb {
                "setup" => host::UserStore::Setup,
                "remove" => host::UserStore::Remove,
                _ => host::UserStore::Boot,
            };
            Action::UserStore(args.required("--user-store")?.to_owned(), operation)
        }
        ["setup", name] if !name.is_empty() => {
            let subject = (*name).to_owned();
            setup(&mut args, user, subject)?
        }
        ["trust"] if forget => Action::Forget,
        ["trust"] => Action::Trust {
            from: args.required("--from")?.into(),
            trusted_roster: args.flags.remove("--trusted-roster").map(str::to_owned),
        },
        ["early"] if !user && args.flags.contains_key("--from") => {
            let manifest = Path::new(args.required("--from")?);
            args.finish()?;
            host::early_manifest(manifest, &Terminal)?;
            return Ok(ExitCode::SUCCESS);
        }
        ["early"] if !user => Action::Early,
        ["early", "tpm2"] if !user => Action::EarlySealed,
        ["update"] | ["update", _] => Action::Update {
            subject,
            from: args.required("--from")?.into(),
            machine: args.machine(user).map(str::to_owned),
        },
        ["receive"] => {
            if !user && args.flag("--rollback-on-failure") {
                Action::ReceiveProtected
            } else {
                Action::Receive
            }
        }
        ["fetch"] if !user => Action::Fetch {
            scheduled: args.flag("--due"),
        },
        ["image", tree] if !user => Action::Image((*tree).into()),
        ["boot"] => Action::Boot,
        ["remove"] => Action::Remove,
        ["rollback"] => Action::Rollback,
        ["status"] => Action::Status,
        _ => return Err(args.usage()),
    };
    args.finish()?;
    host::secure_cli(user, &action)?;
    host::execute(user, action, &Terminal, |question| {
        if yes {
            Ok(true)
        } else {
            prompt::Prompted.confirm(question)
        }
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_or_missing_installations_are_not_successful_comparisons() {
        let status = StatusReport {
            envelope: json::Envelope::new("host-status/1", true),
            state: host::HostStatus::default(),
        };
        json::corpus(status.envelope.schema, "unconfigured", &status);
        let report = Fleet::new(vec![
            deploy::Comparison {
                name: "web".into(),
                status: deploy::State::Current,
                reason: None,
                values: None,
            },
            deploy::Comparison {
                name: "db".into(),
                status: deploy::State::Unknown,
                reason: Some("last attempt failed"),
                values: Some(deploy::Values::Unknown {
                    reason: "last attempt failed",
                }),
            },
        ]);
        json::corpus(report.envelope.schema, "incomplete", &report);
        assert!(!report.envelope.ok);
    }

    #[test]
    fn generate_and_replace_are_independent_explicit_choices() {
        let input = ["seal-initrd", "/run/boot.cred", "--generate"].map(str::to_owned);
        let mut args = Args::parse(&input, grammar::HOST_VERB.form).unwrap();
        assert_eq!(args.words, ["seal-initrd", "/run/boot.cred"]);
        assert!(args.flag("--generate"));
        assert!(!args.flag("--replace"));
        assert!(args.finish().is_ok());

        let input = ["seal-initrd", "/run/boot.cred", "--replace"].map(str::to_owned);
        let mut args = Args::parse(&input, grammar::HOST_VERB.form).unwrap();
        assert!(!args.flag("--generate"));
        assert!(args.flag("--replace"));
        assert!(args.finish().is_ok());
    }
}
