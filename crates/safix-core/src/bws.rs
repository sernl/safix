//! Bitwarden Secrets Manager, read through `bws`, and the whole of how `sync`
//! and `audit` reach it.
//!
//! # The contract
//!
//! Read in the source of `bws` 2.1.0 (<https://github.com/bitwarden/sdk-sm>,
//! tag `bws-v2.1.0`, `crates/bws/src/cli.rs`, `main.rs`, `command/secret.rs`,
//! `render.rs`), and the claims marked observed were seen on 2026-12-25 on the
//! vendor's own 2.1.0 build, run against a local server answering with the
//! token and the ciphertexts of the repository's own `crates/fake-server`:
//!
//! - the machine account's access token comes from `BWS_ACCESS_TOKEN` in the
//!   environment, or from `--access-token`, which safix never passes;
//! - `bws secret list <project-id> --output json` prints a pretty JSON array of
//!   every secret in the project, each `{ "id", "organizationId", "projectId",
//!   "key", "value", "note", "creationDate", "revisionDate" }`, and `[]` for an
//!   empty project (observed);
//! - with no token it exits 1 saying `Missing access token`; a malformed token
//!   exits 1 with one of the parse messages in [`TOKEN_REFUSED`] (observed);
//! - a refusal by the server exits 1 with `Received error message from server:
//!   [<status>] <body>`, for a project it does not hold (`[404 Not Found]`) as
//!   for a token exchange it rejects (`[400 Bad Request]`) (observed against
//!   the local server; which status and body Bitwarden's own service sends was
//!   not);
//! - `bws secret create <key> <value> <project-id>` and
//!   `bws secret edit <id> --value <value>` are the only ways to write, and
//!   both put the value in the argument vector.
//!
//! # Read only
//!
//! A value may cross to a store only on a channel no other process can read,
//! and `bws` offers none for a write, so safix only reads it: every mode that
//! writes is refused when the store is opened, and the declaration refuses it
//! at evaluation. A key is not unique within a project, so a key held by
//! several secrets is refused as ambiguous.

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
pub const TARGET: &str = "bws";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "Bitwarden Secrets Manager";

/// The environment variable that names the store's own command.
pub const BWS_OVERRIDE: &str = "SAFIX_BWS";

/// The variable `bws` reads its access token from, which safix only checks
/// is set.
pub const TOKEN_VARIABLE: &str = "BWS_ACCESS_TOKEN";

/// What the operator does to authenticate.
pub const SIGN_IN: &str = "export BWS_ACCESS_TOKEN=<a machine account access token>";

/// The one mode a read-only store carries.
pub const MODE: &str = "bws-to-safix";

/// Why every other mode is refused.
pub const READ_ONLY: &str = "bws writes a secret only with its value in an argument vector \
     (`bws secret create <key> <value>`, `bws secret edit --value`), which every process on \
     the host can read";

/// What `bws` says when it has no token it can use: none given, one that does
/// not parse, or one the identity service rejected.
const TOKEN_REFUSED: [&str; 9] = [
    "Missing access token",
    "Doesn't contain a decryption key",
    "Has the wrong number of parts",
    "Is the wrong version",
    "Has an invalid identifier",
    "Error decoding base64",
    "Invalid base64 length",
    "invalid_client",
    "[401 ",
];

/// What this transport carries: the value and the note, read out of the
/// listing.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Unsupported,
    url: Channel::Unsupported,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`BWS_OVERRIDE`] names, or `bws`.
#[must_use]
pub fn bws() -> PathBuf {
    named(BWS_OVERRIDE, "bws")
}

/// The project and the key one address names, split at the first `/`: a
/// project is a UUID, so the first `/` always ends it.
#[must_use]
pub fn address(id: &str) -> (&str, &str) {
    id.split_once('/').unwrap_or((id, ""))
}

/// A mapping's Secrets Manager half, as `modules/flake/safix/bws.nix` types
/// it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    project: String,
    key: String,
}

/// Open the projects for one run: refuse every mode that would write the
/// store, then check the token, before any side is read.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a projection that does not carry
/// the declared shape, [`Error::ManagerModeRefused`] for a mode that writes,
/// and whatever [`Bws::preflight`] refuses.
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    for mapping in &declared.mappings {
        Bws::admit(&mapping.id, &mapping.mode)?;
        let side: Side = mapping.side(StoreTarget::Bws)?;
        addresses.insert(mapping.id.clone(), format!("{}/{}", side.project, side.key));
    }
    let store = Bws::new(addresses, progress);
    store.preflight()?;
    Ok(Box::new(store))
}

#[derive(Deserialize)]
struct Listed {
    key: String,
    #[serde(default)]
    value: Option<Concealed>,
    #[serde(default)]
    note: Option<Concealed>,
}

/// The secrets of one project, keyed by key, each key with every secret that
/// carries it.
type Project = BTreeMap<String, Vec<Listed>>;

/// The projects, for the length of one run.
pub struct Bws<'p> {
    program: PathBuf,
    progress: &'p dyn Progress,
    /// Each declared mapping's address, by mapping name.
    addresses: BTreeMap<String, String>,
    listed: RefCell<BTreeMap<String, Project>>,
}

impl<'p> Bws<'p> {
    /// The projects the declared addresses name, not yet asked anything.
    #[must_use]
    pub fn new(addresses: BTreeMap<String, String>, progress: &'p dyn Progress) -> Self {
        Self {
            program: bws(),
            progress,
            addresses,
            listed: RefCell::new(BTreeMap::new()),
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

    /// The authentication check, before any side is read: the token is the
    /// operator's, so safix asks whether it is there and then whether `bws`
    /// can list the first project with it.
    ///
    /// A listing that fails for a reason other than the token, such as a
    /// project the token cannot see, is left to the mapping that names it.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerSignedOut`] when `BWS_ACCESS_TOKEN` is unset or empty or
    /// `bws` refuses it, and [`Error::ManagerUnavailable`] when `bws` cannot be
    /// run.
    pub fn preflight(&self) -> Result<()> {
        if std::env::var_os(TOKEN_VARIABLE).is_none_or(|value| value.is_empty()) {
            return Err(signed_out(format!("{TOKEN_VARIABLE} is not set")));
        }
        let Some(first) = self.addresses.values().next() else {
            return Ok(());
        };
        match self.with_project(address(first).0, |_| ()) {
            Err(refused @ (Error::ManagerSignedOut { .. } | Error::ManagerUnavailable { .. })) => {
                Err(refused)
            }
            _ => Ok(()),
        }
    }

    /// Run `f` over one project's listing, fetched once per run.
    fn with_project<T>(&self, project: &str, f: impl FnOnce(&Project) -> T) -> Result<T> {
        if let Some(held) = self.listed.borrow().get(project) {
            return Ok(f(held));
        }
        let arguments = ["secret", "list", project, "--output", "json"];
        log(
            self.progress,
            &format!("safix: bws {}", arguments.join(" ")),
        );
        let finished = manager::run(&self.program, &arguments, &[], None).map_err(|cause| {
            Error::ManagerUnavailable {
                store: STORE,
                target: TARGET,
                program: self.program.display().to_string(),
                variable: BWS_OVERRIDE,
                cause,
            }
        })?;
        let printed = Zeroizing::new(finished.stdout);
        if !finished.status.success() {
            let complaint = manager::trimmed(&finished.stderr);
            if TOKEN_REFUSED
                .iter()
                .any(|wording| complaint.contains(wording))
            {
                return Err(signed_out(complaint));
            }
            return Err(failed(project, &arguments, complaint));
        }
        let secrets: Vec<Listed> = serde_json::from_slice(&printed).map_err(|cause| {
            failed(
                project,
                &arguments,
                format!("its listing did not parse as the documented JSON: {cause}"),
            )
        })?;
        let mut grouped: Project = BTreeMap::new();
        for secret in secrets {
            grouped.entry(secret.key.clone()).or_default().push(secret);
        }
        let answer = f(&grouped);
        self.listed.borrow_mut().insert(project.to_owned(), grouped);
        Ok(answer)
    }
}

impl StoreEndpoint for Bws<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        format!("the Bitwarden Secrets Manager projects {TOKEN_VARIABLE} can read")
    }
}

impl Endpoint for Bws<'_> {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn read(&self, id: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let (project, key) = address(id);
        let found = self.with_project(project, |secrets| {
            let carrying = secrets.get(key).map_or(&[][..], Vec::as_slice);
            match carrying {
                [] => Ok(None),
                [one] => {
                    let copy =
                        |held: &Option<Concealed>| held.as_ref().map(|held| held.0.duplicate());
                    Ok(Some((copy(&one.value), copy(&one.note))))
                }
                several => Err(Error::ManagerItemAmbiguous {
                    store: STORE,
                    address: id.to_owned(),
                    why: format!("the project holds {} secrets with that key", several.len()),
                }),
            }
        })??;
        let Some((value, note)) = found else {
            return Ok(None);
        };
        let notes = if declared.notes.is_some() {
            manager::held(note.map(Concealed))
        } else {
            None
        };
        Ok(Some(Reading {
            record: Record {
                value: value.filter(|value| !value.is_empty()),
                fields: ResolvedFields {
                    username: None,
                    url: None,
                    notes,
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

    fn list(&self) -> Result<Vec<String>> {
        let mut projects: Vec<&str> = self.addresses.values().map(|id| address(id).0).collect();
        projects.sort_unstable();
        projects.dedup();
        let mut found = Vec::new();
        for project in projects {
            self.with_project(project, |secrets| {
                found.extend(secrets.keys().map(|key| format!("{project}/{key}")));
            })?;
        }
        Ok(found)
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

    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::ManagerItemAmbiguous { .. })
    }

    fn failed(&self, id: &str, output: String) -> Error {
        failed(id, &["<the safix write path>"], output)
    }
}

fn signed_out(output: String) -> Error {
    Error::ManagerSignedOut {
        store: STORE,
        remedy: SIGN_IN.to_owned(),
        output,
    }
}

fn read_only(id: &str) -> Error {
    Error::ManagerChangeRefused {
        store: STORE,
        address: id.to_owned(),
        why: READ_ONLY,
        instead: format!(
            "Change the secret in the Bitwarden web vault, then run: safix sync {TARGET}"
        ),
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
        assert!(Bws::admit("m", MODE).is_ok());
        for mode in ["safix-to-bws", "two-way", "backup"] {
            assert!(Bws::admit("m", mode).is_err());
        }
    }

    #[test]
    fn a_key_holding_a_slash_stays_whole() {
        assert_eq!(address("p/team/db"), ("p", "team/db"));
    }

    /// The bytes `bws` 2.1.0 printed for its fake server's own ciphertexts.
    #[test]
    fn a_listing_parses_with_values_concealed() {
        let printed = r#"[
  {
    "id": "15744a66-341a-4c62-af50-af960166b6bc",
    "organizationId": "f4e44a7f-1190-432a-9d4a-af96013127cb",
    "projectId": null,
    "key": "TUX",
    "value": "🐧",
    "note": "",
    "creationDate": "2026-01-01T00:00:00Z",
    "revisionDate": "2026-01-01T00:00:00Z"
  }
]
"#;
        let listed: Vec<Listed> = serde_json::from_str(printed).unwrap();
        assert_eq!(listed.len(), 1);
        let only = listed.first().unwrap();
        assert_eq!(only.key, "TUX");
        let expected = Secret::read_from(&mut "🐧".as_bytes()).unwrap();
        assert!(only.value.as_ref().unwrap().0.equals(&expected));
    }
}
