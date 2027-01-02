use super::fail;
use crate::deliver::redact::Redactor;
use crate::model::{Generator, Service, TypedKind};
use crate::sandbox::{Envelope, NativeShell};
use crate::terminal::say;
use crate::{Error, Result, Secret, Workspace, typed};
use std::io::Write;
use std::process::{Command, Stdio};

// Bash reads NUL-framed input before executing any project code. Only paths
// cross exec; the values themselves travel through anonymous pipes.
fn inputs(names: impl Iterator<Item = String>, script: &str) -> Result<String> {
    use std::fmt::Write as _;
    let mut body = String::from("set +a\nunset _safix_part\n");
    let mut seen = std::collections::BTreeSet::new();
    for (i, name) in names.enumerate() {
        let name = name.replace('-', "_");
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !seen.insert(name.clone())
        {
            return Err(fail(
                "Choose distinct service input names made of letters, digits and underscores.",
            ));
        }
        let fd = i.saturating_add(3);
        writeln!(
            body,
            r#"IFS= read -r -d '' _safix_part
exec {fd}< <(builtin printf %s "$_safix_part")
unset _safix_part
export {name}=/dev/fd/{fd}"#
        )
        .map_err(|_| refused())?;
    }
    body.push_str(script);
    Ok(body)
}

pub(super) struct Scripts<'a> {
    ws: &'a Workspace,
    name: &'a str,
    record: &'a Generator,
    service: &'a Service,
    authorities: Vec<Secret>,
    runner: Runner,
    tools: Vec<String>,
}

enum Runner {
    Native(NativeShell),
    Nix(Envelope),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Accepted {
    None,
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
        user: &str,
        name: &'a str,
        record: &'a Generator,
        service: &'a Service,
    ) -> Result<Self> {
        if service.client.is_some() {
            service
                .validate_builtin(
                    record.kind,
                    &record.options,
                    record
                        .files
                        .values()
                        .map(|f| (f.output.as_deref(), f.secret)),
                    record.network || !record.prompts.is_empty() || !record.dependencies.is_empty(),
                )
                .map_err(fail)?;
        }
        let tools = service.client.map_or_else(
            || service.runtime_inputs.clone(),
            |client| client.tools(ws.resolved_without_nix()),
        );
        let runner = if ws.resolved_without_nix() {
            let mut hooks = record.clone();
            hooks.network = service.network || service.client.is_some();
            hooks.runtime_inputs.clone_from(&tools);
            Runner::Native(NativeShell::probe(name, &hooks, None)?)
        } else {
            if ws.nix().entry().is_some() && ws.nix().nixpkgs().is_none() {
                return Err(Error::GenerateNeedsNixpkgs);
            }
            Runner::Nix(Envelope::probe(ws.nix(), ws.root())?)
        };
        Ok(Self {
            tools,
            ws,
            name,
            record,
            service,
            authorities: service
                .uses
                .iter()
                .map(|key| {
                    let entry = ws.resolve(user, key)?;
                    if let Some((owner, _)) = ws.placements()?.producer_of(user, key)
                        && super::phase(ws, ws.resolve(user, owner)?)?.is_some()
                    {
                        return Err(fail(format!(
                            "First finish rotating {user} {owner} before using it as an authority."
                        )));
                    }
                    super::credential::current(ws, entry)?.ok_or_else(|| {
                        fail(format!(
                            "Store the authority with safix set {user} {key} before rotating."
                        ))
                    })
                })
                .collect::<Result<_>>()?,
            runner,
        })
    }

    fn command(
        &self,
        script: &str,
        generating: bool,
        stage: Option<&std::path::Path>,
    ) -> Result<Command> {
        match &self.runner {
            Runner::Native(native) => {
                if generating {
                    Ok(NativeShell::probe(self.name, self.record, None)?
                        .command(stage, None, script))
                } else {
                    Ok(native.command(None, None, script))
                }
            }
            Runner::Nix(envelope) => {
                let (tools, network) = if generating {
                    (&self.record.runtime_inputs, self.record.network)
                } else {
                    (
                        &self.tools,
                        self.service.network || self.service.client.is_some(),
                    )
                };
                Ok(self.ws.nix().generator_shell(
                    self.ws.root(),
                    tools,
                    script,
                    &stage.map_or_else(
                        || envelope.service(network),
                        |dir| envelope.confine(Some(dir), network),
                    ),
                ))
            }
        }
    }

    fn call(
        &self,
        script: &str,
        old: &[Secret],
        new: &[Secret],
        generating: bool,
    ) -> Result<(bool, Secret)> {
        let vars = |prefix: &'static str, count| {
            std::iter::once(prefix.to_owned())
                .chain(
                    self.record
                        .files
                        .keys()
                        .map(move |key| format!("{prefix}_{key}")),
                )
                .take(count)
        };
        let authorities = if generating {
            &[][..]
        } else {
            self.authorities.as_slice()
        };
        let names = vars("old", old.len()).chain(vars("new", new.len())).chain(
            self.service
                .uses
                .iter()
                .take(authorities.len())
                .map(|key| format!("use_{key}")),
        );
        let command = self.command(&inputs(names, script)?, generating, None)?;
        run(command, old, new, authorities, None, None)
    }

    fn identity(&self, outputs: &[String]) -> Result<Vec<Secret>> {
        let fragment = typed::fragment(TypedKind::X509Identity, self.record)?;
        let stage = crate::staging::Staging::establish(false)?;
        let out = stage.directory(std::path::Path::new("out"))?;
        let mut command = self.command(&fragment.script, true, Some(stage.root()))?;
        let status = command
            .envs(fragment.environment.iter().map(|(k, v)| (*k, v)))
            .env("out", &out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| refused())?;
        if !status.success() {
            return Err(refused());
        }
        typed::collect_fragment(&fragment, &out, self.record, self.name, outputs)
    }

    pub(super) fn mint(&self, old: &[Secret]) -> Result<Vec<Secret>> {
        let outputs = super::credential::names(self.name, self.record)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let kind = self.record.kind.ok_or_else(refused)?;
        let values = if let Some(db) = &self.service.database {
            self.database("preflight", old, &[])?;
            let mut parts = typed::mint(
                kind,
                self.record,
                self.name,
                outputs.get(..1).ok_or_else(refused)?,
                false,
            )?;
            if self.service.overlaps() {
                parts.push(Secret::read_from(&mut db.users(old)?.1.as_bytes())?);
            }
            parts
        } else if kind == TypedKind::Command {
            let typed::options::Spec::Command { command } = typed::spec_of(kind, self.record)?
            else {
                return Err(refused());
            };
            let (ok, value) = self.call(&command, old, &[], true)?;
            if !ok {
                return Err(refused());
            }
            vec![value]
        } else if kind == TypedKind::X509Identity {
            self.identity(&outputs)?
        } else {
            typed::mint(kind, self.record, self.name, &outputs, false)?
        };
        if values.len() != outputs.len()
            || values.iter().any(|v| v.is_empty() || v.contains_nul())
            || values
                .first()
                .zip(old.first())
                .is_some_and(|(a, b)| a.equals(b))
        {
            return Err(fail(
                "The candidate must be nonempty, different and contain no NUL. Fix the generator and retry.",
            ));
        }
        if let Some(validation) = self.record.validation.as_deref().filter(|s| !s.is_empty()) {
            for (name, value) in outputs.iter().zip(&values) {
                let mut cmd = self.command(validation, true, None)?;
                cmd.env("out_name", name);
                if !run(cmd, old, &values, &[], Some(value), None)?.0 {
                    return Err(Error::ValidationRejected {
                        generator: self.name.to_owned(),
                        output: name.clone(),
                    });
                }
            }
        }
        Ok(values)
    }

    fn database(&self, op: &str, old: &[Secret], new: &[Secret]) -> Result<Secret> {
        let db = self.service.database.as_ref().ok_or_else(refused)?;
        let client = self.service.client.ok_or_else(refused)?;
        let header = db.header(client, op, old, new)?;
        let command = self.command(include_str!("database.sh"), false, None)?;
        let (ok, word) = run(command, old, new, &self.authorities, None, Some(&header))?;
        if ok {
            return Ok(word);
        }
        Err(fail(match word.expose() {
            b"unchecked" => {
                "This server does not check passwords for this connection. Require password authentication before retrying."
            }
            b"timeout" => {
                "Database statement or lock timeout. Resolve the contention before retrying the rotation."
            }
            b"plugin" => {
                "MariaDB rotation requires only mysql_native_password on each login. For other or multiple methods, use service scripts."
            }
            b"password" => {
                "The database login failed. Check the stored password, login and account host before retrying."
            }
            b"input" => {
                "Use a single-line database password without quotes, backslashes or whitespace, or use service scripts."
            }
            b"permission" => {
                "The database refused the operation. Check the login's grants before retrying."
            }
            b"tls" => {
                "Cannot verify the database server certificate. Check the server name and system CA bundle. Even localhost requires a certificate; only 127.0.0.1 and ::1 are exempt."
            }
            _ => {
                "Cannot verify the database operation. Check connectivity, client tools, grants and certificate trust (required even for localhost). PostgreSQL needs lc_messages = 'C' to identify rejected passwords."
            }
        }))
    }

    pub(super) fn verify(&self, old: &[Secret], new: &[Secret]) -> Result<Accepted> {
        let (ok, word) = if self.service.database.is_some() {
            (true, self.database("verify", old, new)?)
        } else {
            self.call(
                self.service.verify.as_deref().ok_or_else(refused)?,
                old,
                new,
                false,
            )?
        };
        let answer = word.expose();
        match (ok, answer.strip_suffix(b"\n").unwrap_or(answer)) {
            (true, b"none") if old.is_empty() => Ok(Accepted::None),
            (true, b"old") if !old.is_empty() => Ok(Accepted::Old),
            (true, b"new") => Ok(Accepted::New),
            (true, b"both") if !old.is_empty() => Ok(Accepted::Both),
            _ => Err(fail(
                "Unknown service state. Check connectivity and verify both credentials, then retry safix rotate.",
            )),
        }
    }

    pub(super) fn mutate(
        &self,
        op: &str,
        script: Option<&str>,
        old: &[Secret],
        new: &[Secret],
    ) -> Result<Accepted> {
        // Even a nonzero exit may mean the server committed and the reply was lost.
        if self.service.database.is_some() {
            self.database(op, old, new)?;
        } else {
            let _ = self.call(script.ok_or_else(refused)?, old, new, false)?;
        }
        self.verify(old, new)
    }
}

fn run(
    mut command: Command,
    old: &[Secret],
    new: &[Secret],
    authorities: &[Secret],
    validation: Option<&Secret>,
    header: Option<&str>,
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
            if let Some(value) = validation {
                return value.write_to(&mut input);
            }
            if let Some(header) = header {
                input.write_all(header.as_bytes())?;
            }
            for value in old.iter().chain(new).chain(authorities) {
                value.write_to(&mut input)?;
                input.write_all(&[0])?;
            }
            Ok::<_, std::io::Error>(())
        });
        let errors = s.spawn(move || Secret::read_from(&mut err));
        let output = Secret::read_from(&mut out);
        (sender.join(), output, errors.join())
    });
    let status = child.wait().map_err(|_| refused())?;
    let output = output?;
    let errors = errors.map_err(|_| refused())??;
    if header.is_none() && !errors.is_empty() {
        let mask = Redactor::credentials(
            old.iter()
                .chain(new)
                .chain(authorities)
                .chain(new.is_empty().then_some(&output)),
        )?;
        let mut stream = mask.stream();
        let mut message = Vec::new();
        stream.push(errors.expose(), &mut message);
        stream.finish(&mut message);
        say!("{}", String::from_utf8_lossy(&message));
    }
    if validation.is_none() && !matches!(sent, Ok(Ok(()))) {
        return Err(refused());
    }
    Ok((status.success(), output))
}
