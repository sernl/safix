//! The operator's Proton Pass vaults, reached through `pass-cli`, and the whole
//! of how `sync` and `audit` reach them.
//!
//! # The contract
//!
//! Read out of `pass-cli`'s published reference
//! (<https://protonpass.github.io/pass-cli/commands/item/>, fetched 2026-12-24,
//! which documents 2.8.2), checked against the `--help` of `pass-cli` 2.5.1, the
//! version nixpkgs packages, and against what that binary printed with no
//! session (recorded in `tests/support/protonpass-stub.rs`'s header):
//!
//! - `pass-cli info` answers for the session and, with none, exits one saying
//!   `This operation requires an authenticated client`.
//! - `pass-cli item list <vault> --filter-state active --output json` prints
//!   `{ "items": [{ "id", "share_id", "title", .. }], .. }`.
//! - `pass-cli item view --vault-name <v> --item-title <t> --field <f>` prints
//!   one field's raw value followed by a newline; an item that is not there
//!   reports `No item found`, a field it does not carry `Field does not exist`.
//! - `pass-cli item create login --vault-name <v> --from-template -` reads
//!   `{ "title", "username", "email", "password", "urls" }` on standard input.
//! - `pass-cli item update` changes a field only through
//!   `--field name=value` in the argument vector, the only form 2.5.1's own
//!   `--help` offers and the only form the reference documents.
//!
//! # Creating is allowed, changing is refused
//!
//! The one write channel that keeps a value off the argument vector is a
//! template on standard input, and it only creates. So a mapping whose store
//! side is absent creates a login item, and a write to an item that exists is
//! refused with what the operator does instead: change it in a Proton Pass app.
//! `item update`, `item delete`, `item trash` and `item move` are never run, so
//! nothing is ever deleted, and an item is never replaced by a new one.
//!
//! A two-way mapping is refused when the store is opened: its agreement would
//! have to be rewritten after every convergence, which is a change of an
//! existing item.
//!
//! # Fields
//!
//! The username and the url ride in the creating template. A login template
//! has no note and no tags, so both are refused at evaluation.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{
    Capabilities, Channel, Endpoint, Existing, Field, Reading, Record, ResolvedFields,
};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::manager;
use crate::progress::{Progress, log};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The target word `sync` and `audit` name this store by.
pub const TARGET: &str = "protonpass";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "Proton Pass";

/// The environment variable that names the store's own command.
pub const PASS_CLI_OVERRIDE: &str = "SAFIX_PROTON_PASS";

/// What the operator runs to sign in.
pub const SIGN_IN: &str = "pass-cli login";

/// The variable an agent session requires before an audited item command.
const AGENT_REASON: &str = "PROTON_PASS_AGENT_REASON";

/// Why an existing item is never written.
pub const NO_SAFE_CHANGE: &str = "pass-cli changes an existing item only through `item update \
     --field name=value`, which puts the value in an argument vector every process on the host \
     can read, and its other way to change one is to delete the item and create another";

/// Why two-way is refused.
pub const NO_TWO_WAY: &str = "a two-way mapping rewrites its recorded agreement on the item \
     after every convergence, and pass-cli cannot change an existing item without exposing the \
     value or deleting the item";

/// What this transport carries, per field.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Unsupported,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`PASS_CLI_OVERRIDE`] names, or `pass-cli`.
#[must_use]
pub fn pass_cli() -> PathBuf {
    named(PASS_CLI_OVERRIDE, "pass-cli")
}

/// The vault and the item title one address names, split at the first `/`.
#[must_use]
pub fn address(id: &str) -> (&str, &str) {
    id.split_once('/').unwrap_or((id, ""))
}

/// A mapping's Proton Pass half, as `modules/flake/safix/protonpass.nix`
/// types it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    vault: String,
    title: String,
}

/// Open the vaults for one run: read every declared address, refuse a mode
/// this store cannot carry, then check the session, before any side is read.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a projection that does not carry
/// the declared shape, [`Error::ManagerModeRefused`] for a two-way mapping,
/// and whatever [`ProtonPass::preflight`] refuses.
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    for mapping in &declared.mappings {
        ProtonPass::admit(&mapping.id, &mapping.mode)?;
        let side: Side = mapping.side(StoreTarget::ProtonPass)?;
        addresses.insert(mapping.id.clone(), format!("{}/{}", side.vault, side.title));
    }
    let store = ProtonPass::new(addresses, progress);
    store.preflight()?;
    Ok(Box::new(store))
}

#[derive(Deserialize)]
struct Listing {
    items: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    title: String,
}

/// The vaults, for the length of one run.
pub struct ProtonPass<'p> {
    program: PathBuf,
    progress: &'p dyn Progress,
    /// Each declared mapping's address, `<vault>/<title>`, by mapping name.
    addresses: BTreeMap<String, String>,
    vaults: Vec<String>,
    /// How many active items carry each title, per vault, as listed once.
    titles: RefCell<BTreeMap<String, BTreeMap<String, usize>>>,
}

impl<'p> ProtonPass<'p> {
    /// The vaults the declared addresses name, not yet asked anything.
    #[must_use]
    pub fn new(addresses: BTreeMap<String, String>, progress: &'p dyn Progress) -> Self {
        let mut vaults: Vec<String> = Vec::new();
        for id in addresses.values() {
            let vault = address(id).0.to_owned();
            if !vaults.contains(&vault) {
                vaults.push(vault);
            }
        }
        Self {
            program: pass_cli(),
            progress,
            addresses,
            vaults,
            titles: RefCell::new(BTreeMap::new()),
        }
    }

    /// Refuse a mode this store cannot carry, before anything is asked.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerModeRefused`] for a two-way mapping.
    pub fn admit(mapping: &str, mode: &str) -> Result<()> {
        if mode == "two-way" {
            return Err(Error::ManagerModeRefused {
                store: STORE,
                mapping: mapping.to_owned(),
                mode: mode.to_owned(),
                why: NO_TWO_WAY,
            });
        }
        Ok(())
    }

    /// The session check, once per run and before any side is read.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerUnavailable`] or [`Error::ManagerSignedOut`].
    pub fn preflight(&self) -> Result<()> {
        let finished = self.invoke(&words(&["info"]), None)?;
        if finished.status.success() {
            return Ok(());
        }
        Err(Error::ManagerSignedOut {
            store: STORE,
            remedy: SIGN_IN.to_owned(),
            output: manager::trimmed(&finished.stderr),
        })
    }

    /// How many active items in a vault carry each title, listed once.
    fn census(&self, vault: &str) -> Result<BTreeMap<String, usize>> {
        if let Some(held) = self.titles.borrow().get(vault) {
            return Ok(held.clone());
        }
        let arguments = words(&[
            "item",
            "list",
            vault,
            "--filter-state",
            "active",
            "--output",
            "json",
        ]);
        let finished = self.invoke(&arguments, None)?;
        if !finished.status.success() {
            return Err(failed(
                vault,
                &arguments,
                manager::trimmed(&finished.stderr),
            ));
        }
        let listing: Listing = serde_json::from_slice(&finished.stdout).map_err(|cause| {
            failed(
                vault,
                &arguments,
                format!("its listing did not parse as the documented JSON: {cause}"),
            )
        })?;
        let mut counted = BTreeMap::new();
        for item in listing.items {
            let seen: &mut usize = counted.entry(item.title).or_default();
            *seen = seen.saturating_add(1);
        }
        self.titles
            .borrow_mut()
            .insert(vault.to_owned(), counted.clone());
        Ok(counted)
    }

    /// One field of one item, or none where the item carries no such field.
    fn field(&self, id: &str, name: &str) -> Result<Option<Secret>> {
        let (vault, title) = address(id);
        let arguments = words(&[
            "item",
            "view",
            "--vault-name",
            vault,
            "--item-title",
            title,
            "--field",
            name,
        ]);
        let finished = self.invoke(&arguments, None)?;
        let mut printed = Zeroizing::new(finished.stdout);
        if !finished.status.success() {
            let complaint = manager::trimmed(&finished.stderr);
            if complaint.contains("Field does not exist") {
                return Ok(None);
            }
            return Err(failed(id, &arguments, complaint));
        }
        if printed.last() == Some(&b'\n') {
            printed.pop();
        }
        let value = Secret::read_from(&mut printed.as_slice())?;
        Ok((!value.is_empty()).then_some(value))
    }

    fn invoke(&self, arguments: &[String], payload: Option<&[u8]>) -> Result<std::process::Output> {
        log(
            self.progress,
            &format!("safix: pass-cli {}", arguments.join(" ")),
        );
        let reason: OsString = std::env::var_os(AGENT_REASON)
            .unwrap_or_else(|| OsString::from(format!("safix sync {TARGET}")));
        manager::run(
            &self.program,
            arguments,
            &[(AGENT_REASON, OsStr::new(&reason))],
            payload,
        )
        .map_err(|cause| Error::ManagerUnavailable {
            store: STORE,
            target: TARGET,
            program: self.program.display().to_string(),
            variable: PASS_CLI_OVERRIDE,
            cause,
        })
    }
}

impl StoreEndpoint for ProtonPass<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        format!("the Proton Pass vaults {}", self.vaults.join(", "))
    }
}

impl Endpoint for ProtonPass<'_> {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    fn read(&self, id: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let (vault, title) = address(id);
        match self.census(vault)?.get(title).copied().unwrap_or(0) {
            0 => return Ok(None),
            1 => {}
            several => {
                return Err(Error::ManagerItemAmbiguous {
                    store: STORE,
                    address: id.to_owned(),
                    why: format!("the vault holds {several} active items with that title"),
                });
            }
        }
        let value = self.field(id, "password")?;
        let username = match declared.username {
            Some(_) => self.field(id, "username")?.map(Field::Resolved),
            None => None,
        };
        let url = match declared.url {
            Some(_) => self.field(id, "url")?.map(Field::Resolved),
            None => None,
        };
        Ok(Some(Reading {
            record: Record {
                value,
                fields: ResolvedFields {
                    username,
                    url,
                    notes: None,
                    tags: Vec::new(),
                },
            },
            memory: None,
        }))
    }

    /// A new login item, created from a template on standard input; an
    /// existing item is refused.
    fn write(
        &mut self,
        id: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        if existing == Existing::Present || memory.is_some() {
            return Err(change_refused(id));
        }
        let Some(value) = record.value.as_ref() else {
            return Err(Error::NoValueRead);
        };
        let (vault, title) = address(id);
        let mut template = Zeroizing::new(Vec::new());
        template_of(&mut *template, title, value, &record.fields)
            .map_err(|cause| Error::SecretRead { cause })?;
        let arguments = words(&[
            "item",
            "create",
            "login",
            "--vault-name",
            vault,
            "--from-template",
            "-",
        ]);
        let finished = self.invoke(&arguments, Some(&template))?;
        if !finished.status.success() {
            return Err(failed(id, &arguments, manager::trimmed(&finished.stderr)));
        }
        if let Some(counted) = self.titles.borrow_mut().get_mut(vault) {
            let seen = counted.entry(title.to_owned()).or_default();
            *seen = seen.saturating_add(1);
        }
        Ok(())
    }

    /// Never reached for an admitted mapping; refused all the same.
    fn remember(&mut self, id: &str, _memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        Err(change_refused(id))
    }

    fn list(&self) -> Result<Vec<String>> {
        let mut found = Vec::new();
        for vault in &self.vaults {
            for (title, count) in self.census(vault)? {
                for _ in 0..count {
                    found.push(format!("{vault}/{title}"));
                }
            }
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
        failed(id, &[String::from("<the safix write path>")], output)
    }
}

/// The refusal for a write to an item that exists.
fn change_refused(id: &str) -> Error {
    Error::ManagerChangeRefused {
        store: STORE,
        address: id.to_owned(),
        why: NO_SAFE_CHANGE,
        instead: format!(
            "Change the item in a Proton Pass app to the value safix holds, or remove it there \
             so the next run creates it: safix sync {TARGET}"
        ),
    }
}

/// The login template, streamed so the value is encoded where it is written.
fn template_of<W: std::io::Write>(
    sink: &mut W,
    title: &str,
    value: &Secret,
    fields: &ResolvedFields,
) -> std::io::Result<()> {
    let string = |sink: &mut W, field: Option<&Field>| -> std::io::Result<()> {
        match field {
            None => sink.write_all(b"null"),
            Some(Field::Literal(text)) => {
                serde_json::to_writer(&mut *sink, text).map_err(std::io::Error::other)
            }
            Some(Field::Resolved(secret)) => secret.write_json_to(sink),
        }
    };
    sink.write_all(b"{\"title\":")?;
    serde_json::to_writer(&mut *sink, title).map_err(std::io::Error::other)?;
    sink.write_all(b",\"username\":")?;
    string(sink, fields.username.as_ref())?;
    sink.write_all(b",\"email\":null,\"password\":")?;
    value.write_json_to(sink)?;
    sink.write_all(b",\"urls\":[")?;
    if let Some(url) = fields.url.as_ref() {
        string(sink, Some(url))?;
    }
    sink.write_all(b"]}")
}

fn words(arguments: &[&str]) -> Vec<String> {
    arguments.iter().map(|word| (*word).to_owned()).collect()
}

fn failed(id: &str, arguments: &[String], output: String) -> Error {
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
    fn the_template_carries_the_value_and_the_declared_fields() {
        let value = Secret::read_from(&mut "s3cr\"et\nline".as_bytes()).unwrap();
        let fields = ResolvedFields {
            username: Some(Field::Literal("alice".to_owned())),
            url: Some(Field::Literal("https://grafana.example.invalid".to_owned())),
            notes: None,
            tags: Vec::new(),
        };
        let mut out = Vec::new();
        template_of(&mut out, "grafana", &value, &fields).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed.get("title"), Some(&"grafana".into()));
        assert_eq!(parsed.get("password"), Some(&"s3cr\"et\nline".into()));
        assert_eq!(parsed.get("username"), Some(&"alice".into()));
        assert_eq!(
            parsed.pointer("/urls/0"),
            Some(&"https://grafana.example.invalid".into())
        );
    }

    #[test]
    fn two_way_is_refused_and_the_one_way_modes_are_admitted() {
        assert!(ProtonPass::admit("m", "two-way").is_err());
        for mode in ["safix-to-protonpass", "protonpass-to-safix", "backup"] {
            assert!(ProtonPass::admit("m", mode).is_ok());
        }
    }
}
