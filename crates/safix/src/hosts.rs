//! Commands that deliver and install ciphertext without a Nix activation.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use super::{Refusal, Terminal, grammar, prompt, workspace};
use safix_core::generate::Interaction as _;
use safix_core::host::{self, Action, Destination, Setup};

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
                "--output" | "--from" | "--to" | "--machine" | "--initrd-identity" | "--rotate"
                | "--user-store" | "--trusted-roster" => words
                    .next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .ok_or_else(|| Refusal::OptionNeedsValue {
                        option: word.into(),
                    })?,
                "--user"
                | "--forget"
                | "--yes"
                | "--generate-key"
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

fn deliver(input: &[String], remote: bool) -> Outcome {
    let mut args = Args::parse(
        input,
        if remote {
            grammar::DEPLOY.form
        } else {
            grammar::BUNDLE.form
        },
    )?;
    let user = args.flag("--user");
    let machine = args.machine(user);
    let destination = if remote {
        Destination::Remote(args.required("--to")?)
    } else {
        Destination::Directory(Path::new(args.required("--output")?))
    };
    args.finish()?;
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

pub(super) fn bundle(input: &[String]) -> Outcome {
    deliver(input, false)
}
pub(super) fn deploy(input: &[String]) -> Outcome {
    deliver(input, true)
}

pub(super) fn host(input: &[String]) -> Outcome {
    let mut args = Args::parse(input, grammar::HOST_VERB.form)?;
    let user = args.flag("--user");
    let yes = matches!(args.words.first(), Some(&"setup" | &"remove")) && args.flag("--yes");
    let forget = args.words == ["trust"] && args.flag("--forget");
    let subject = args.words.get(1).map(|word| (*word).to_owned());
    let action = match args.words.as_slice() {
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
            let initrd_identity = args.flags.remove("--initrd-identity").map(Into::into);
            if initrd_identity.is_some() != args.flag("--accept-unencrypted-identity") {
                return Err(args.usage());
            }
            Action::Setup(Setup {
                subject,
                machine: args.machine(user).map(str::to_owned),
                from: args.flags.remove("--from").map(Into::into),
                trusted_roster: args.flags.remove("--trusted-roster").map(str::to_owned),
                initrd_identity,
                generate_key: args.flag("--generate-key"),
                rotation: args.flags.remove("--rotate").map(Into::into),
                allow_disk_staging: args.flag("--allow-disk-staging"),
                allow_disk_store: args.flag("--allow-disk-store"),
            })
        }
        ["trust"] if forget => Action::Forget,
        ["trust"] => Action::Trust {
            from: args.required("--from")?.into(),
            trusted_roster: args.flags.remove("--trusted-roster").map(str::to_owned),
        },
        ["early"] if !user => Action::Early,
        ["update"] | ["update", _] => Action::Update {
            subject,
            from: args.required("--from")?.into(),
            machine: args.machine(user).map(str::to_owned),
        },
        ["receive"] => Action::Receive,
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
