//! The operator's Passbolt server, read through `passbolt`, the
//! `go-passbolt-cli` client, and the whole of how `sync` and `audit` reach it.
//!
//! # The contract
//!
//! Read in the source of `go-passbolt-cli` 0.5.2, the version nixpkgs packages
//! (<https://github.com/passbolt/go-passbolt-cli>, tag `v0.5.2`,
//! `internal/cmd/root.go`, `internal/cmd/get.go`,
//! `internal/cmd/resource/get.go`, `json.go`, `internal/util/client.go`), and
//! of the `go-passbolt` 0.8.3 library it links (`api/errors.go`). What is marked
//! observed was seen from the packaged 0.5.2 client, and
//! `crates/safix/tests/passbolt_client.rs` drives a read through it against a
//! server the test answers for:
//!
//! - the server address, the private key, its passphrase and the MFA settings
//!   come from the operator's configuration file or environment
//!   (`viper.AutomaticEnv`); there is no session to resume, so every command
//!   logs in and logs out;
//! - `passbolt get resource --id <uuid> --json` prints one JSON object with
//!   `name`, `username`, `uri`, `password` and `description`, each always
//!   present and empty where the resource holds none, among other members;
//! - a passphrase the configuration does not hold, and a TOTP code under
//!   `mfaMode = interactive-totp`, are read from standard input, which safix
//!   closes, so both fail rather than wait; a blank line can precede the object
//!   on standard output, where the prompts end their line;
//! - an error is one `Error: ` line on standard error and exit status 1. What
//!   fails before the login completes starts with one of [`NOT_LOGGED_IN`], and
//!   a server that cannot be reached is among those, worded `doing Request:
//!   request: <cause>` (observed).
//!   What fails after it starts with `getting resource`, `getting secret` or
//!   `decrypting resource`, and a server's answer carries `API error (code
//!   <status>)`;
//! - a login saves newly found session keys, which are encrypted to the
//!   operator, back to the server (`SaveSessionKeysAndLogout`); that is the
//!   client's own cache and no resource changes;
//! - `passbolt create resource --password <value>` and `passbolt update
//!   resource --password <value>` are the only ways to write a password, and
//!   both put it in the argument vector.
//!
//! # Read only
//!
//! A value may cross to a store only on a channel no other process can read,
//! and this client offers none for a write, so safix only reads it: every mode
//! that writes is refused when the store is opened, and the declaration refuses
//! it at evaluation.
//!
//! # The address is the resource's id
//!
//! Resource names are not unique in Passbolt and the client reads by id alone,
//! so a mapping names the UUID, which matches one resource or none.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::manager::{self, Concealed};
use crate::progress::{Progress, log};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The target word `sync` and `audit` name this store by.
pub const TARGET: &str = "passbolt";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "Passbolt";

/// The environment variable that names the store's own command.
pub const PASSBOLT_OVERRIDE: &str = "SAFIX_PASSBOLT";

/// What the operator does so the client can log in without asking.
pub const SIGN_IN: &str = "set serverAddress, userPrivateKey and userPassword in ~/.config/go-passbolt-cli/go-passbolt-cli.toml";

/// The one mode a read-only store carries.
pub const MODE: &str = "passbolt-to-safix";

/// Why every other mode is refused.
pub const READ_ONLY: &str = "go-passbolt-cli writes a password only as `--password <value>`, an \
     argument vector every process on the host can read";

/// How the client words a request that never got an answer, whether or not it
/// was the login: the server is unreachable, not the operator signed out.
const UNANSWERED: &str = "doing Request: request:";

/// How a failure that precedes a completed login starts, in `GetClient`'s own
/// words.
const NOT_LOGGED_IN: [&str; 6] = [
    "Error: serverAddress is not defined",
    "Error: userPrivateKey is not defined",
    "Error: reading Password:",
    "Error: creating Client:",
    "Error: verifying Server:",
    "Error: logging in:",
];

/// How the client reports a resource the server does not hold for this user.
const NOT_FOUND: &str = "getting resource: API error (code 404)";

/// What this transport carries, per field: reads only.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`PASSBOLT_OVERRIDE`] names, or `passbolt`.
#[must_use]
pub fn passbolt() -> PathBuf {
    named(PASSBOLT_OVERRIDE, "passbolt")
}

/// A mapping's Passbolt half, as `modules/flake/safix/passbolt.nix` types it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    id: String,
}

/// Open the server for one run: refuse every mode that would write it, then
/// log in once, before any side is read.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a projection that does not carry
/// the declared shape, [`Error::ManagerModeRefused`] for a mode that writes,
/// and whatever [`Passbolt::preflight`] refuses.
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    for mapping in &declared.mappings {
        Passbolt::admit(&mapping.id, &mapping.mode)?;
        let side: Side = mapping.side(StoreTarget::Passbolt)?;
        addresses.insert(mapping.id.clone(), side.id);
    }
    let store = Passbolt::new(addresses, progress);
    store.preflight()?;
    Ok(Box::new(store))
}

/// One resource, as `get resource --json` prints it.
#[derive(Deserialize)]
struct Resource {
    #[serde(default)]
    username: Option<Concealed>,
    #[serde(default)]
    uri: Option<Concealed>,
    #[serde(default)]
    password: Option<Concealed>,
    #[serde(default)]
    description: Option<Concealed>,
}

/// The server, for the length of one run.
pub struct Passbolt<'p> {
    program: PathBuf,
    progress: &'p dyn Progress,
    /// Each declared mapping's resource id, by mapping name.
    addresses: BTreeMap<String, String>,
    /// The resource the login check read, kept for the read that wants it: each
    /// invocation logs in again, and a server may refuse a TOTP code twice.
    first: RefCell<Option<(String, Option<Resource>)>>,
}

impl<'p> Passbolt<'p> {
    /// The server, not yet asked anything.
    #[must_use]
    pub fn new(addresses: BTreeMap<String, String>, progress: &'p dyn Progress) -> Self {
        Self {
            program: passbolt(),
            progress,
            addresses,
            first: RefCell::new(None),
        }
    }

    /// Refuse every mode that would write the store.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerModeRefused`] for any mode but [`MODE`].
    pub fn admit(mapping: &str, mode: &str) -> Result<()> {
        if mode == MODE {
            return Ok(());
        }
        Err(Error::ManagerModeRefused {
            store: STORE,
            mapping: mapping.to_owned(),
            mode: mode.to_owned(),
            why: READ_ONLY,
        })
    }

    /// The login check, before any side is read. The client has no command that
    /// only logs in, so this reads the first declared resource.
    ///
    /// A failure past the login, such as a resource this user cannot see, is
    /// left to the mapping that names it.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerUnavailable`] when `passbolt` cannot be run, and
    /// [`Error::ManagerSignedOut`] when it could not log in.
    pub fn preflight(&self) -> Result<()> {
        let Some(first) = self.addresses.values().next() else {
            return Ok(());
        };
        match self.fetch(first) {
            Ok(resource) => {
                self.first.replace(Some((first.clone(), resource)));
                Ok(())
            }
            Err(refused @ (Error::ManagerSignedOut { .. } | Error::ManagerUnavailable { .. })) => {
                Err(refused)
            }
            Err(_) => Ok(()),
        }
    }

    /// One resource, or none where the server holds none by that id.
    fn fetch(&self, id: &str) -> Result<Option<Resource>> {
        let arguments = ["get", "resource", "--id", id, "--json"];
        log(
            self.progress,
            &format!("safix: passbolt {}", arguments.join(" ")),
        );
        let finished = manager::run(&self.program, &arguments, &[], None).map_err(|cause| {
            Error::ManagerUnavailable {
                store: STORE,
                target: TARGET,
                program: self.program.display().to_string(),
                variable: PASSBOLT_OVERRIDE,
                cause,
            }
        })?;
        let printed = Zeroizing::new(finished.stdout);
        if !finished.status.success() {
            let complaint = manager::trimmed(&finished.stderr);
            if !complaint.contains(UNANSWERED)
                && complaint
                    .lines()
                    .any(|line| NOT_LOGGED_IN.iter().any(|start| line.starts_with(start)))
            {
                return Err(Error::ManagerSignedOut {
                    store: STORE,
                    remedy: SIGN_IN.to_owned(),
                    output: complaint,
                });
            }
            if complaint.contains(NOT_FOUND) {
                return Ok(None);
            }
            return Err(failed(id, &arguments, complaint));
        }
        serde_json::from_slice(&printed).map(Some).map_err(|cause| {
            failed(
                id,
                &arguments,
                format!("its output did not parse as the documented JSON: {cause}"),
            )
        })
    }
}

impl StoreEndpoint for Passbolt<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the Passbolt server passbolt is configured for")
    }
}

impl Endpoint for Passbolt<'_> {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn read(&self, id: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let checked = self.first.borrow_mut().take_if(|held| held.0 == id);
        let found = match checked {
            Some((_, resource)) => resource,
            None => self.fetch(id)?,
        };
        let Some(resource) = found else {
            return Ok(None);
        };
        let keep = |wanted: bool, field: Option<Concealed>| {
            if wanted { manager::held(field) } else { None }
        };
        Ok(Some(Reading {
            record: Record {
                value: resource
                    .password
                    .map(|held| held.0)
                    .filter(|value| !value.is_empty()),
                fields: ResolvedFields {
                    username: keep(declared.username.is_some(), resource.username),
                    url: keep(declared.url.is_some(), resource.uri),
                    notes: keep(declared.notes.is_some(), resource.description),
                    tags: Vec::new(),
                },
            },
            memory: None,
        }))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn write(
        &mut self,
        id: &str,
        _record: &Record,
        _existing: Existing,
        _memory: Option<&Secret>,
    ) -> Result<()> {
        Err(read_only(id))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn remember(&mut self, id: &str, _memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        Err(read_only(id))
    }

    /// None: a mapping names a resource and no folder, so there is no
    /// namespace to report undeclared resources under, and listing the server
    /// would decrypt every resource this user can see.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn absent(&self, mapping: &str, id: &str, mode: &'static str, existing: Existing) -> Error {
        Error::ManagerItemAbsent {
            store: STORE,
            target: TARGET,
            mapping: mapping.to_owned(),
            address: id.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn failed(&self, id: &str, output: String) -> Error {
        failed(id, &["<the safix write path>"], output)
    }
}

fn read_only(id: &str) -> Error {
    Error::ManagerChangeRefused {
        store: STORE,
        address: id.to_owned(),
        why: READ_ONLY,
        instead: format!("Change the resource in Passbolt itself, then run: safix sync {TARGET}"),
    }
}

fn failed(id: &str, arguments: &[&str], output: String) -> Error {
    Error::ManagerCommandFailed {
        store: STORE,
        address: id.to_owned(),
        arguments: arguments.join(" "),
        output,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reading_mode_is_admitted() {
        assert!(Passbolt::admit("m", MODE).is_ok());
        for mode in ["safix-to-passbolt", "two-way", "backup"] {
            assert!(matches!(
                Passbolt::admit("m", mode),
                Err(Error::ManagerModeRefused { .. })
            ));
        }
    }

    /// The blank line is what the client's own prompt handling prints before
    /// the object.
    #[test]
    fn a_resource_parses_past_a_leading_blank_line_with_its_value_concealed() {
        let printed = b"\n{\n  \"folder_parent_id\": \"\",\n  \"name\": \"grafana\",\n  \"username\": \"alice\",\n  \"uri\": \"\",\n  \"password\": \"p\\nq\",\n  \"description\": \"\",\n  \"metadata\": { \"name\": \"grafana\" },\n  \"deleted\": false,\n  \"expired\": false\n}\n";
        let found: Resource = serde_json::from_slice(printed).unwrap();
        let expected = Secret::read_from(&mut "p\nq".as_bytes()).unwrap();
        assert!(found.password.as_ref().unwrap().0.equals(&expected));
    }
}
