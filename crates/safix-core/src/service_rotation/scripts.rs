use super::fail;
use crate::deliver::redact::Redactor;
use crate::model::{Generator, Service, TypedKind};
use crate::sandbox::{Envelope, NativeShell};
use crate::terminal::say;
use crate::{Error, Result, Secret, Workspace, typed};
use std::io::Write;
use std::process::{Command, Stdio};

// Nix and the sandbox launcher both close extra descriptors. Split the two
// NUL-terminated text values inside bash. No value crosses exec in argv or env.
const INPUTS: &str = r#"set +a
unset _safix_old _safix_new
IFS= read -r -d '' _safix_old
IFS= read -r -d '' _safix_new
exec 3< <(builtin printf %s "$_safix_old")
exec 4< <(builtin printf %s "$_safix_new")
unset _safix_old _safix_new
export old=/dev/fd/3 new=/dev/fd/4
"#;

pub(super) struct Scripts<'a> {
    ws: &'a Workspace,
    name: &'a str,
    record: &'a Generator,
    service: &'a Service,
    runner: Runner,
}

enum Runner {
    Native(NativeShell),
    Nix(Envelope),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Accepted {
    Old,
    New,
    Both,
}

fn refused() -> Error {
    fail(
        "Cannot run a service script. Check the sandbox, tools and network grant, then retry rotation.",
    )
}

impl<'a> Scripts<'a> {
    pub(super) fn new(
        ws: &'a Workspace,
        name: &'a str,
        record: &'a Generator,
        service: &'a Service,
    ) -> Result<Self> {
        let runner = if ws.resolved_without_nix() {
            let mut hooks = record.clone();
            hooks.network = service.network;
            hooks.runtime_inputs.clone_from(&service.runtime_inputs);
            Runner::Native(NativeShell::probe(name, &hooks, None)?)
        } else {
            if ws.nix().entry().is_some() && ws.nix().nixpkgs().is_none() {
                return Err(Error::GenerateNeedsNixpkgs);
            }
            Runner::Nix(Envelope::probe(ws.nix(), ws.root())?)
        };
        Ok(Self {
            ws,
            name,
            record,
            service,
            runner,
        })
    }

    fn command(&self, script: &str, generating: bool) -> Result<Command> {
        match &self.runner {
            Runner::Native(native) => {
                if generating {
                    Ok(NativeShell::probe(self.name, self.record, None)?
                        .command(None, None, script))
                } else {
                    Ok(native.command(None, None, script))
                }
            }
            Runner::Nix(envelope) => {
                let (tools, network) = if generating {
                    (&self.record.runtime_inputs, self.record.network)
                } else {
                    (&self.service.runtime_inputs, self.service.network)
                };
                Ok(self.ws.nix().generator_shell(
                    self.ws.root(),
                    tools,
                    script,
                    &envelope.service(network),
                ))
            }
        }
    }

    pub(super) fn mint(&self, old: &Secret) -> Result<Secret> {
        let kind = self.record.kind.ok_or_else(refused)?;
        let value = if kind == TypedKind::Command {
            let typed::options::Spec::Command { command } = typed::spec_of(kind, self.record)?
            else {
                return Err(refused());
            };
            let (ok, value) = run(
                self.command(&format!("{INPUTS}{command}"), true)?,
                old,
                None,
                false,
            )?;
            if !ok {
                return Err(refused());
            }
            value
        } else {
            typed::mint(kind, self.record, self.name, &[self.name.to_owned()], false)?
                .pop()
                .ok_or_else(refused)?
        };
        if value.is_empty() || value.contains_nul() || value.equals(old) {
            return Err(fail(
                "The candidate must be nonempty, different and contain no NUL. Fix the generator and retry.",
            ));
        }
        if let Some(validation) = self.record.validation.as_deref().filter(|s| !s.is_empty()) {
            let mut cmd = self.command(validation, true)?;
            cmd.env("out_name", self.name);
            if !run(cmd, old, Some(&value), true)?.0 {
                return Err(Error::ValidationRejected {
                    generator: self.name.to_owned(),
                    output: self.name.to_owned(),
                });
            }
        }
        Ok(value)
    }

    pub(super) fn verify(&self, old: &Secret, new: &Secret) -> Result<Accepted> {
        let cmd = self.command(&format!("{INPUTS}{}", self.service.verify), false)?;
        let (ok, word) = run(cmd, old, Some(new), false)?;
        let answer = word.expose();
        match (ok, answer.strip_suffix(b"\n").unwrap_or(answer)) {
            (true, b"old") => Ok(Accepted::Old),
            (true, b"new") => Ok(Accepted::New),
            (true, b"both") => Ok(Accepted::Both),
            _ => Err(fail(
                "Unknown service state. Check connectivity and verify both credentials, then retry rotation.",
            )),
        }
    }

    pub(super) fn mutate(&self, script: &str, old: &Secret, new: &Secret) -> Result<Accepted> {
        let cmd = self.command(&format!("{INPUTS}{script}"), false)?;
        // Even a nonzero exit may mean the server committed and the reply was lost.
        let _ = run(cmd, old, Some(new), false)?;
        self.verify(old, new)
    }
}

fn run(
    mut command: Command,
    old: &Secret,
    new: Option<&Secret>,
    validation: bool,
) -> Result<(bool, Secret)> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| refused())?;
    let mut input = child.stdin.take().ok_or_else(refused)?;
    let mut out = child.stdout.take().ok_or_else(refused)?;
    let mut err = child.stderr.take().ok_or_else(refused)?;
    let (sent, output, errors) = std::thread::scope(|s| {
        let sender = s.spawn(move || {
            if let Some(value) = new.filter(|_| validation) {
                return value.write_to(&mut input);
            }
            old.write_to(&mut input)?;
            input.write_all(&[0])?;
            if let Some(value) = new {
                value.write_to(&mut input)?;
            }
            input.write_all(&[0])
        });
        let errors = s.spawn(move || Secret::read_from(&mut err));
        let output = Secret::read_from(&mut out);
        (sender.join(), output, errors.join())
    });
    let status = child.wait().map_err(|_| refused())?;
    let output = output?;
    let errors = errors.map_err(|_| refused())??;
    if !errors.is_empty() {
        let mask = Redactor::new([("old", old), ("new", new.unwrap_or(&output))])?;
        let mut stream = mask.stream();
        let mut message = Vec::new();
        stream.push(errors.expose(), &mut message);
        stream.finish(&mut message);
        say!("{}", String::from_utf8_lossy(&message));
    }
    if !validation && !matches!(sent, Ok(Ok(()))) {
        return Err(refused());
    }
    Ok((status.success(), output))
}
