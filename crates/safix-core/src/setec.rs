//! Secrets in a setec server, through the `setec` command.
//!
//! Three subcommands and no others, each naming the declared server:
//!
//! - `setec -s <server> get <name>`, whose output is the active version's bytes
//!   and nothing more where it is not a terminal;
//! - `setec -s <server> put --verbatim <name>`, which reads the value from
//!   standard input to its end and prints the version it was saved as;
//! - `setec -s <server> activate <name> <version>`, because a new version of a
//!   secret that already has one is saved without becoming the one readers get.
//!
//! No version is ever deleted: `delete` and `delete-version` are never run, so
//! every value setec held before a write is still there to activate.
//!
//! # Fidelity
//!
//! Written from the command's own help, its source and docs/api.md at commit
//! bc168fdb2362 of github.com/tailscale/setec. The server authenticates its
//! callers through a tailnet, so no test of this repository runs the real one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{
    StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, bytes_of, said,
};

/// The variable naming the `setec` to run.
pub const SETEC_OVERRIDE: &str = "SAFIX_SETEC";

/// What follows a secret's name in the name of the one remembering its two-way
/// agreement. `modules/flake/safix/setec.nix` refuses a declaration naming one.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

const TARGET: &str = StoreTarget::Setec.word();

/// The target's settings, as `flake.safix.setec` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The server's URL.
    server: Option<String>,
}

/// One mapping's store half.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    name: String,
}

impl Side {
    fn address(&self) -> String {
        self.name.clone()
    }
}

/// The declared server, for the length of one run.
pub struct Setec {
    program: PathBuf,
    server: String,
    sides: BTreeMap<String, Side>,
}

impl Setec {
    /// The declared server. Nothing is asked of it until a mapping is read.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a declaration the projection
    /// does not carry in this shape or one with no server.
    pub fn open(declared: &StoreDeclared) -> Result<Self> {
        let settings: Settings = declared.settings(StoreTarget::Setec)?;
        let Some(server) = settings.server else {
            return Err(Error::StoreDeclarationUnreadable {
                option: StoreTarget::Setec.option(),
                mapping: None,
                cause: String::from("no server is declared"),
            });
        };
        let mut sides = BTreeMap::new();
        for mapping in &declared.mappings {
            sides.insert(mapping.id.clone(), mapping.side(StoreTarget::Setec)?);
        }
        Ok(Self {
            program: named(SETEC_OVERRIDE, "setec"),
            server,
            sides,
        })
    }

    fn run(&self, arguments: &[&str], body: Option<&[u8]>) -> Result<Output> {
        let mut command = Command::new(&self.program);
        command.arg("-s").arg(&self.server).args(arguments);
        crate::target_report::run(TARGET, SETEC_OVERRIDE, &mut command, body)
    }

    fn failure(&self, address: &str, arguments: &[&str], finished: &Output) -> Error {
        Error::StoreToolFailed {
            target: TARGET,
            address: address.to_owned(),
            command: format!("setec -s {} {}", self.server, arguments.join(" ")),
            output: said(finished),
        }
    }

    /// The active version of one secret, or none where the server has no such
    /// secret.
    fn value(&self, name: &str) -> Result<Option<Secret>> {
        let mut finished = self.run(&["get", name], None)?;
        let shown = Zeroizing::new(std::mem::take(&mut finished.stdout));
        if finished.status.success() {
            return Secret::read_from(&mut shown.as_slice()).map(Some);
        }
        let said = said(&finished);
        if said.ends_with("failed to get secret: not found") {
            return Ok(None);
        }
        Err(Error::StoreUnusable {
            target: TARGET,
            place: name.to_owned(),
            reason: format!("{} did not give the secret ({said})", self.server),
            remedy: format!(
                "Check that this machine is on the tailnet and granted get on the secret: setec \
                 -s {} get {name}. safix never signs in to a tailnet.",
                self.server
            ),
        })
    }

    /// Write one secret, make the new version the active one, and read it back.
    fn put(&self, name: &str, value: &Secret) -> Result<()> {
        let arguments = ["put", "--verbatim", name];
        let finished = self.run(&arguments, Some(&bytes_of(value)?))?;
        if !finished.status.success() {
            return Err(self.failure(name, &arguments, &finished));
        }
        let printed = String::from_utf8_lossy(&finished.stdout);
        let version = printed
            .lines()
            .find(|line| line.starts_with("Secret saved as "))
            .and_then(|line| line.rsplit_once(", version "))
            .and_then(|(_, version)| version.trim().parse::<u64>().ok())
            .ok_or_else(|| Error::StoreToolFailed {
                target: TARGET,
                address: name.to_owned(),
                command: format!("setec -s {} {}", self.server, arguments.join(" ")),
                output: String::from("setec did not say which version it saved"),
            })?;
        if version != 1 {
            let version = version.to_string();
            let arguments = ["activate", name, &version];
            let finished = self.run(&arguments, None)?;
            if !finished.status.success() {
                return Err(self.failure(name, &arguments, &finished));
            }
        }
        if self.value(name)?.is_some_and(|held| held.equals(value)) {
            Ok(())
        } else {
            Err(Error::StoreWriteNotHeld {
                target: TARGET,
                address: name.to_owned(),
            })
        }
    }
}

fn companion_of(name: &str) -> String {
    format!("{name}{STATE_SUFFIX}")
}

impl Endpoint for Setec {
    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: a setec secret is a name and bytes.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Unsupported,
            url: Channel::Unsupported,
            notes: Channel::Unsupported,
            tags: Channel::Unsupported,
            multiline: true,
        }
    }

    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        Ok(self.value(address)?.map(|value| Reading {
            record: Record {
                value: if value.is_empty() { None } else { Some(value) },
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        self.value(&companion_of(address)).ok()?
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = &record.value else {
            return Err(Error::NoValueRead);
        };
        if value.is_empty() {
            return Err(Error::StoreWriteRefused {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from("setec refuses an empty value"),
                remedy: String::from("Give the entry a value, or remove the mapping."),
            });
        }
        self.put(address, value)?;
        match memory {
            Some(memory) => self.remember(address, memory, ResolvedFields::default()),
            None => Ok(()),
        }
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        self.put(&companion_of(address), memory)
    }

    /// Nothing: a tailnet's server holds other services' secrets.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        crate::target_report::absent(TARGET, mapping, address, mode, existing)
    }

    fn refuses(&self, error: &Error) -> bool {
        crate::target_report::refuses(error)
    }

    fn failed(&self, address: &str, output: String) -> Error {
        crate::target_report::failed(TARGET, address, output)
    }
}

impl StoreEndpoint for Setec {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(Side::address)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        self.server.clone()
    }
}
