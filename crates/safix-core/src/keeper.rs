//! The operator's Keeper vault, read through Keeper Commander, `keeper`, and
//! the whole of how `sync` and `audit` reach it.
//!
//! # The contract
//!
//! Read in the source of Keeper Commander 18.2.1
//! (<https://github.com/Keeper-Security/Commander>, tag `v18.2.1`,
//! `keepercommander/__main__.py`, `cli.py`, `commands/record.py`, `record.py`,
//! `commands/utils.py`, `auth/console_ui.py`). What is marked observed was seen
//! on 2026-12-25 on the 18.2.1 package from the Python package index: the
//! signed-out answer from the command itself, and the JSON from its own `get` command over records put in
//! its cache by hand, with no account and no service:
//!
//! - `keeper --skip-scan get --format json --legacy -- <uid>` logs in with the
//!   persistent login the operator set up, downloads the vault, and prints one
//!   JSON object with `record_uid`, `title`, `login`, `password`, `login_url`
//!   and `notes`, leaving out each of the last four where the record holds none
//!   (observed). `--legacy` gives typed and untyped records that one shape, and
//!   `--skip-scan` skips the security scans and device registration a login
//!   otherwise runs;
//! - a `password` the vault does not let this user view is printed as
//!   [`MASKED`] (observed);
//! - an argument that is no UID is looked for as a path and then as part of a
//!   title, so the object printed can be another record, a folder or a team,
//!   and several matches print a JSON array; nothing found exits 1 with `get:
//!   Cannot find any object with UID: <uid>`;
//! - with no account configured it prints `Data center:` on standard error,
//!   asks for an email on standard input, which safix closes, and exits 1
//!   (observed); a persistent login that needs an answer says `Persistent login
//!   is not working in this non-interactive environment` and exits 0 having
//!   printed nothing;
//! - a file in the working directory named like the command, here `get`, is run
//!   as a script of Commander commands, and a `config.json` there is taken as
//!   the configuration, so safix runs it from `/`, never from the repository;
//! - reading a record queues an `open_record` event for the account's audit
//!   log.
//!
//! # Read only
//!
//! Commander writes a password as `password=<value>` in the argument vector, or
//! from a file of commands, or on the standard input its login prompts read as
//! well. None of those keeps a value private, so safix only reads it: every mode
//! that writes is refused when the store is opened, and the declaration refuses
//! it at evaluation.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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
pub const TARGET: &str = "keeper";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "Keeper";

/// The environment variable that names the store's own command.
pub const KEEPER_OVERRIDE: &str = "SAFIX_KEEPER";

/// What the operator runs to sign in and keep the login for later commands.
pub const SIGN_IN: &str = "keeper shell, then: login <your Keeper email>, this-device register, this-device persistent-login on";

/// The one mode a read-only store carries.
pub const MODE: &str = "keeper-to-safix";

/// Why every other mode is refused.
pub const READ_ONLY: &str = "Keeper Commander writes a password only as `password=<value>` in an \
     argument vector, in a file of commands, or on the standard input its own login prompts read";

/// What Commander prints for a password this user may not view.
const MASKED: &str = "******";

/// What Commander says on standard error when it has no login it can use
/// without asking.
const NOT_LOGGED_IN: [&str; 2] = ["Data center:", "Persistent login is not working"];

/// What Commander says when nothing matches the UID.
const NOT_FOUND: &str = "Cannot find any object with UID";

/// Where Commander runs: a directory holding neither a file it would run as a
/// script nor a configuration it would take for the operator's.
const DIRECTORY: &str = "/";

/// What this transport carries, per field: reads only.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`KEEPER_OVERRIDE`] names, or `keeper`.
#[must_use]
pub fn keeper() -> PathBuf {
    named(KEEPER_OVERRIDE, "keeper")
}

/// A mapping's Keeper half, as `modules/flake/safix/keeper.nix` types it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    uid: String,
}

/// Open the vault for one run: refuse every mode that would write it, then
/// log in once, before any side is read.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a projection that does not carry
/// the declared shape, [`Error::ManagerModeRefused`] for a mode that writes,
/// and whatever [`Keeper::preflight`] refuses.
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    for mapping in &declared.mappings {
        Keeper::admit(&mapping.id, &mapping.mode)?;
        let side: Side = mapping.side(StoreTarget::Keeper)?;
        addresses.insert(mapping.id.clone(), side.uid);
    }
    let store = Keeper::new(addresses, progress);
    store.preflight()?;
    Ok(Box::new(store))
}

/// One object, as `get --format json --legacy` prints it. A folder and a team
/// carry no `record_uid`.
#[derive(Deserialize)]
struct Printed {
    #[serde(default)]
    record_uid: Option<String>,
    #[serde(default)]
    login: Option<Concealed>,
    #[serde(default)]
    password: Option<Concealed>,
    #[serde(default)]
    login_url: Option<Concealed>,
    #[serde(default)]
    notes: Option<Concealed>,
}

/// The vault, for the length of one run.
pub struct Keeper<'p> {
    program: PathBuf,
    progress: &'p dyn Progress,
    /// Each declared mapping's record UID, by mapping name.
    addresses: BTreeMap<String, String>,
    /// The record the login check read, kept for the read that wants it: each
    /// invocation logs in and downloads the vault again.
    first: RefCell<Option<(String, Option<Printed>)>>,
}

impl<'p> Keeper<'p> {
    /// The vault, not yet asked anything.
    #[must_use]
    pub fn new(addresses: BTreeMap<String, String>, progress: &'p dyn Progress) -> Self {
        Self {
            program: keeper(),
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

    /// The login check, before any side is read: the first declared record,
    /// which logs in as every other read does.
    ///
    /// A failure past the login is left to the mapping it concerns.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerUnavailable`] when `keeper` cannot be run, and
    /// [`Error::ManagerSignedOut`] when it could not log in without asking.
    pub fn preflight(&self) -> Result<()> {
        let Some(first) = self.addresses.values().next() else {
            return Ok(());
        };
        match self.fetch(first) {
            Ok(record) => {
                self.first.replace(Some((first.clone(), record)));
                Ok(())
            }
            Err(refused @ (Error::ManagerSignedOut { .. } | Error::ManagerUnavailable { .. })) => {
                Err(refused)
            }
            Err(_) => Ok(()),
        }
    }

    /// One record, or none where the vault holds nothing the UID matches.
    fn fetch(&self, uid: &str) -> Result<Option<Printed>> {
        let arguments = [
            "--skip-scan",
            "get",
            "--format",
            "json",
            "--legacy",
            "--",
            uid,
        ];
        log(
            self.progress,
            &format!("safix: keeper {}", arguments.join(" ")),
        );
        let finished =
            manager::run_in(Path::new(DIRECTORY), &self.program, &arguments).map_err(|cause| {
                Error::ManagerUnavailable {
                    store: STORE,
                    target: TARGET,
                    program: self.program.display().to_string(),
                    variable: KEEPER_OVERRIDE,
                    cause,
                }
            })?;
        let printed = Zeroizing::new(finished.stdout);
        let complaint = manager::trimmed(&finished.stderr);
        // Commander exits zero having printed nothing when a login gives up, so
        // the status alone does not say a record was read.
        if !finished.status.success() || printed.trim_ascii().is_empty() {
            if NOT_LOGGED_IN
                .iter()
                .any(|wording| complaint.contains(wording))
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
            return Err(failed(uid, &arguments, complaint));
        }
        if printed.trim_ascii_start().starts_with(b"[") {
            return Err(ambiguous(uid, "keeper found several objects by that name"));
        }
        let record: Printed = serde_json::from_slice(&printed).map_err(|cause| {
            failed(
                uid,
                &arguments,
                format!("its output did not parse as the documented JSON: {cause}"),
            )
        })?;
        if record.record_uid.as_deref() != Some(uid) {
            return Err(ambiguous(
                uid,
                "the one object it matches is not a record with that UID",
            ));
        }
        Ok(Some(record))
    }
}

impl StoreEndpoint for Keeper<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the Keeper vault keeper is logged in to")
    }
}

impl Endpoint for Keeper<'_> {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn read(&self, uid: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let checked = self.first.borrow_mut().take_if(|held| held.0 == uid);
        let found = match checked {
            Some((_, record)) => record,
            None => self.fetch(uid)?,
        };
        let Some(record) = found else {
            return Ok(None);
        };
        let value = record.password.map(|held| held.0);
        if value.as_ref().is_some_and(is_masked) {
            return Err(Error::ManagerCommandFailed {
                store: STORE,
                address: uid.to_owned(),
                arguments: String::from("get --format json --legacy"),
                output: format!(
                    "keeper printed '{MASKED}' for the password, which is what it prints when \
                     the vault does not let this account view it"
                ),
            });
        }
        let keep = |wanted: bool, field: Option<Concealed>| {
            if wanted { manager::held(field) } else { None }
        };
        Ok(Some(Reading {
            record: Record {
                value: value.filter(|value| !value.is_empty()),
                fields: ResolvedFields {
                    username: keep(declared.username.is_some(), record.login),
                    url: keep(declared.url.is_some(), record.login_url),
                    notes: keep(declared.notes.is_some(), record.notes),
                    tags: Vec::new(),
                },
            },
            memory: None,
        }))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn write(
        &mut self,
        uid: &str,
        _record: &Record,
        _existing: Existing,
        _memory: Option<&Secret>,
    ) -> Result<()> {
        Err(read_only(uid))
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn remember(&mut self, uid: &str, _memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        Err(read_only(uid))
    }

    /// None: a mapping names a record and no folder, so there is no namespace
    /// to report undeclared records under.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn absent(&self, mapping: &str, uid: &str, mode: &'static str, existing: Existing) -> Error {
        Error::ManagerItemAbsent {
            store: STORE,
            target: TARGET,
            mapping: mapping.to_owned(),
            address: uid.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::ManagerItemAmbiguous { .. })
    }

    fn failed(&self, uid: &str, output: String) -> Error {
        failed(uid, &["<the safix write path>"], output)
    }
}

/// Whether a password is the mask Commander prints in place of one it withholds.
fn is_masked(value: &Secret) -> bool {
    Secret::read_from(&mut MASKED.as_bytes()).is_ok_and(|mask| value.equals(&mask))
}

fn ambiguous(uid: &str, why: &str) -> Error {
    Error::ManagerItemAmbiguous {
        store: STORE,
        address: uid.to_owned(),
        why: why.to_owned(),
    }
}

fn read_only(uid: &str) -> Error {
    Error::ManagerChangeRefused {
        store: STORE,
        address: uid.to_owned(),
        why: READ_ONLY,
        instead: format!("Change the record in a Keeper app, then run: safix sync {TARGET}"),
    }
}

fn failed(uid: &str, arguments: &[&str], output: String) -> Error {
    Error::ManagerCommandFailed {
        store: STORE,
        address: uid.to_owned(),
        arguments: arguments.join(" "),
        output,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reading_mode_is_admitted() {
        assert!(Keeper::admit("m", MODE).is_ok());
        for mode in ["safix-to-keeper", "two-way", "backup"] {
            assert!(matches!(
                Keeper::admit("m", mode),
                Err(Error::ManagerModeRefused { .. })
            ));
        }
    }

    #[test]
    fn the_mask_is_recognised_and_a_password_containing_it_is_not() {
        let secret = |text: &str| Secret::read_from(&mut text.as_bytes()).unwrap();
        assert!(is_masked(&secret("******")));
        assert!(!is_masked(&secret("*******")));
        assert!(!is_masked(&secret("x")));
    }
}
