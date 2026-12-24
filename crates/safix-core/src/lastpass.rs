//! The operator's `LastPass` vault, reached through `lpass`, and the whole of how
//! `sync` and `audit` reach it.
//!
//! # The contract, read out of the tool's own source
//!
//! Every claim here was read in `lastpass-cli` 1.6.2, the version nixpkgs
//! packages (`edit.c`, `cmd-edit.c`, `cmd-show.c`, `cmd-ls.c`, `cmd-sync.c`,
//! `blob.c`, `agent.c`, `cmd.c`), against its manual page `lpass.1`, and the
//! ones a run depends on are driven against `lpass` built with the mock server
//! its own test suite links in place of the service
//! (`crates/safix/tests/lastpass_mock.rs`):
//!
//! - `lpass sync` loads the decryption key and waits for the upload queue to
//!   drain; it downloads nothing (`cmd_sync` passes no blob to `init_all`). A
//!   client nobody logged in to dies with `Could not find decryption key`, and
//!   one whose agent lost the key asks `LPASS_ASKPASS`, which here answers
//!   nothing, so it dies with `Unable to retrieve password from askpass`. A key
//!   kept with `login --plaintext-key` is found without the agent, which is why
//!   the session is not judged by `lpass status`, which asks the agent alone.
//! - `--sync=now` on a reading command fetches the vault when the service holds
//!   a newer version than the local copy (`blob_get_latest`), so one `ls
//!   --sync=now` refreshes the local copy and every later read takes
//!   `--sync=no` from it.
//! - `lpass show --sync=no --json <name>` prints a JSON array of the matching
//!   accounts with `id`, `name`, `fullname`, `username`, `password`, `url` and
//!   `note`; a name matches an account's id, its name or its full name
//!   (`find_matching_accounts`); several matches print `Multiple matches found.`
//!   and the matches' names on standard output and exit zero, so ambiguity is
//!   detected here rather than read from a status; no match dies with `Could
//!   not find specified account(s).`
//! - `lpass edit --non-interactive --password|--username|--url|--notes <name>`
//!   reads standard input to end of stream and drops exactly one trailing
//!   newline (`read_file_buf`, then the `value[len - 1]` strip in
//!   `edit_account`), and keeps the bytes before the first NUL (`strlen`); a
//!   name that matches nothing creates a new site account with that full name
//!   (`edit_new_account`), one that matches several dies.
//! - `--field` refuses on a site account ("Editing fields of entries that are
//!   not secure notes is currently not supported"), so an account carries no
//!   custom field safix could keep its memory in, and tags do not exist.
//! - `lpass ls --format=%aN [GROUP]`, with standard output not a terminal,
//!   prints one full name per line, and a shared folder as a line ending in
//!   `/`.
//! - every prompt for the master password goes to `LPASS_ASKPASS` when it is
//!   set (`password_prompt`), and to standard input when
//!   `LPASS_DISABLE_PINENTRY=1`.
//! - `edit --sync=no` changes the local copy and queues the upload, which the
//!   `lpass sync` after each written account then waits for. `lpass sync` exits
//!   zero whether or not the queued upload was accepted, so a write the service
//!   rejected is not visible to safix here; this was not observed against the
//!   service.
//!
//! # Values cross on standard input and nowhere else
//!
//! One `edit` per field, each with that field's bytes and one newline on a
//! pipe, so the stored bytes are the value's own. The argument vector carries
//! the flags and the address alone. A value or field holding a NUL byte is
//! refused rather than written, because `lpass` would keep only what precedes
//! it.
//!
//! `LPASS_ASKPASS` is set to `false` on every invocation. A run whose agent
//! lost the key would otherwise prompt, and with `LPASS_DISABLE_PINENTRY=1` in
//! the operator's environment that prompt would read the value safix is piping
//! as a master-password attempt. `false` prints nothing, so `lpass` dies with
//! "Unable to retrieve password from askpass" before it reads a byte, and the
//! preflight has already refused that state in plainer words.
//!
//! # The address is the full name, and is held to it
//!
//! A mapping names an account by its full name, `<folder>/<name>`. Because
//! `lpass` also matches a bare name and an id, a read whose single match has a
//! different full name is refused as ambiguous rather than taken, and an
//! address made of digits alone is refused because `lpass` would read it as an
//! id. A present account is written through its id, so the write lands on the
//! account the read compared.
//!
//! # The memory is a companion account
//!
//! A two-way mapping's agreement is the password of `<address>.safix-sync-state`
//! beside the mapped account, because a site account carries no field safix can
//! write. What it holds is the line `safix-sync-v1 <sha256 of the agreed
//! value>`: no value, but a digest that confirms a guess at the value to anyone
//! who can read the companion. `lpass share limit` can show a member of a shared
//! folder the companion and not the account, which `docs/guides/lastpass.md`
//! states with what to do about it. The account's `last_modified_gmt`, which would
//! give nothing away, cannot replace it: `lpass` writes the word `skipped` for it
//! on every local save (`blob.c`), so after any change it says nothing about which
//! side moved.
//!
//! The companion is created by the same `edit` that writes any value; when it
//! is missing, a two-way mapping whose sides differ is a conflict that writes
//! nothing.
//!
//! # Nothing is deleted
//!
//! `lpass rm`, `lpass mv`, `lpass duplicate`, `lpass generate`, `lpass import`,
//! `lpass export` and `lpass login` are never run.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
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
pub const TARGET: &str = "lastpass";

/// The store's name, as its vendor spells it.
pub const STORE: &str = "LastPass";

/// The environment variable that names the store's own command.
pub const LPASS_OVERRIDE: &str = "SAFIX_LPASS";

/// The suffix of the companion account a two-way mapping's agreement lives in.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

/// What the operator runs to sign in, as `lpass.1` documents it.
pub const SIGN_IN: &str = "lpass login <your LastPass email>";

/// What `lpass` says when it holds no key it can use without asking: nobody
/// logged in (`cmd.c`), or an agent that lost the key and an askpass that
/// answered nothing or could not be started (`password.c`).
const SIGNED_OUT: [&str; 3] = [
    "Could not find decryption key",
    "Unable to retrieve password from askpass",
    "Unable to execute askpass",
];

/// The id `lpass` gives an account it created locally and has not uploaded,
/// which `find_matching_accounts` never matches as an id.
const UNSAVED_ID: &str = "0";

/// What this transport carries, per field.
///
/// Every field `lpass edit` has a flag for crosses on standard input; tags do
/// not exist in a `LastPass` account. `multiline` because each `edit` reads to end
/// of stream.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// The store's own command [`LPASS_OVERRIDE`] names, or `lpass`.
#[must_use]
pub fn lpass_cli() -> PathBuf {
    named(LPASS_OVERRIDE, "lpass")
}

/// The companion account of one address.
#[must_use]
pub fn companion_of(address: &str) -> String {
    format!("{address}{STATE_SUFFIX}")
}

/// A mapping's `LastPass` half, as `modules/flake/safix/lastpass.nix` types it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    /// The account's full name.
    name: String,
}

/// Open the vault for one run: read every declared address, then check the
/// session and refresh the local copy, before any side is read.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a projection that does not carry
/// the declared shape, and whatever [`LastPass::preflight`] refuses.
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    for mapping in &declared.mappings {
        let side: Side = mapping.side(StoreTarget::LastPass)?;
        addresses.insert(mapping.id.clone(), side.name);
    }
    let store = LastPass::new(addresses, progress);
    store.preflight()?;
    Ok(Box::new(store))
}

/// One account as `show --json` prints it.
#[derive(Deserialize)]
struct Account {
    id: String,
    fullname: String,
    #[serde(default)]
    username: Option<Concealed>,
    #[serde(default)]
    password: Option<Concealed>,
    #[serde(default)]
    url: Option<Concealed>,
    #[serde(default)]
    note: Option<Concealed>,
}

/// The vault, for the length of one run.
///
/// No `Debug`: nothing here is a value, but the ids and names of an operator's
/// accounts are not something a stray formatting call should print.
pub struct LastPass<'p> {
    program: PathBuf,
    progress: &'p dyn Progress,
    /// Each declared mapping's address, by mapping name.
    addresses: BTreeMap<String, String>,
    /// The folders the declared addresses live in, which is what
    /// [`Endpoint::list`] enumerates.
    folders: BTreeSet<String>,
    /// The id of each account this run read, which is what a write to a
    /// present account names.
    ids: RefCell<BTreeMap<String, String>>,
}

impl<'p> LastPass<'p> {
    /// The vault the declared addresses live in, not yet asked anything.
    #[must_use]
    pub fn new(addresses: BTreeMap<String, String>, progress: &'p dyn Progress) -> Self {
        let folders = addresses
            .values()
            .filter_map(|address| {
                address
                    .rsplit_once('/')
                    .map(|(folder, _)| folder.to_owned())
            })
            .collect();
        Self {
            program: lpass_cli(),
            progress,
            addresses,
            folders,
            ids: RefCell::new(BTreeMap::new()),
        }
    }

    /// The session check and the refresh, once per run and before any side is
    /// read: `lpass sync`, which needs the key and sends what an earlier run
    /// queued, then one `ls --sync=now`, which fetches the vault when the
    /// service holds a newer one.
    ///
    /// # Errors
    ///
    /// [`Error::ManagerUnavailable`] when `lpass` cannot be run,
    /// [`Error::ManagerSignedOut`] when it holds no key it can use without
    /// asking, and [`Error::ManagerRefreshFailed`] when the local copy cannot be
    /// brought up to date.
    pub fn preflight(&self) -> Result<()> {
        let session = self.invoke(&words(&["sync", "--color=never"]), None)?;
        if !session.status.success() {
            let output = said(&session);
            if SIGNED_OUT.iter().any(|wording| output.contains(wording)) {
                return Err(Error::ManagerSignedOut {
                    store: STORE,
                    remedy: SIGN_IN.to_owned(),
                    output,
                });
            }
            return Err(Error::ManagerRefreshFailed {
                store: STORE,
                remedy: SIGN_IN.to_owned(),
                output,
            });
        }
        let mut refresh = words(&["ls", "--sync=now", "--color=never", "--format=%aN"]);
        refresh.extend(self.folders.first().cloned());
        let refreshed = self.invoke(&refresh, None)?;
        if !refreshed.status.success() {
            return Err(Error::ManagerRefreshFailed {
                store: STORE,
                remedy: SIGN_IN.to_owned(),
                output: said(&refreshed),
            });
        }
        Ok(())
    }

    /// Send the uploads this run's edits queued, and wait for them.
    fn flush(&self, address: &str) -> Result<()> {
        let arguments = words(&["sync", "--color=never"]);
        let finished = self.invoke(&arguments, None)?;
        if finished.status.success() {
            return Ok(());
        }
        Err(failed(address, &arguments, said(&finished)))
    }

    /// The account at one address, or none where the vault holds none.
    fn account(&self, address: &str) -> Result<Option<Account>> {
        if !address.is_empty() && address.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::ManagerItemAmbiguous {
                store: STORE,
                address: address.to_owned(),
                why: String::from("lpass reads an address made of digits alone as an account id"),
            });
        }
        let arguments = words(&["show", "--sync=no", "--json", "--color=never", address]);
        let finished = self.invoke(&arguments, None)?;
        let printed = Zeroizing::new(finished.stdout);
        if !finished.status.success() {
            let complaint = manager::trimmed(&finished.stderr);
            if complaint.contains("Could not find specified account") {
                return Ok(None);
            }
            return Err(failed(address, &arguments, complaint));
        }
        if printed.starts_with(b"Multiple matches found.") {
            return Err(Error::ManagerItemAmbiguous {
                store: STORE,
                address: address.to_owned(),
                why: String::from("lpass found several accounts by that name"),
            });
        }
        let mut accounts: Vec<Account> = serde_json::from_slice(&printed).map_err(|cause| {
            failed(
                address,
                &arguments,
                format!("its answer did not parse as the documented JSON: {cause}"),
            )
        })?;
        match (accounts.pop(), accounts.is_empty()) {
            (None, _) => Ok(None),
            (Some(account), true) if account.fullname == address => Ok(Some(account)),
            (Some(account), true) => Err(Error::ManagerItemAmbiguous {
                store: STORE,
                address: address.to_owned(),
                why: format!(
                    "the one account it matches is '{}', so the address names it by part of \
                     its name rather than by its full name",
                    account.fullname
                ),
            }),
            (Some(_), false) => Err(Error::ManagerItemAmbiguous {
                store: STORE,
                address: address.to_owned(),
                why: String::from("lpass found several accounts by that name"),
            }),
        }
    }

    /// One `edit` of one field, its bytes on standard input.
    fn edit(&self, address: &str, name: &str, flag: &str, bytes: &[u8]) -> Result<()> {
        let arguments = words(&[
            "edit",
            "--sync=no",
            "--non-interactive",
            "--color=never",
            flag,
            name,
        ]);
        let finished = self.invoke(&arguments, Some(bytes))?;
        if finished.status.success() {
            return Ok(());
        }
        Err(failed(
            address,
            &arguments,
            manager::trimmed(&finished.stderr),
        ))
    }

    /// The value, then each declared field, at one account.
    fn write_account(&self, address: &str, record: &Record, existing: Existing) -> Result<()> {
        let Some(value) = record.value.as_ref() else {
            return Err(Error::NoValueRead);
        };
        // A present account by the id this run read; an absent one by its full
        // name, which the first edit creates and every later edit then finds.
        let name = match existing {
            Existing::Present => self
                .ids
                .borrow()
                .get(address)
                .cloned()
                .unwrap_or_else(|| address.to_owned()),
            Existing::Absent => address.to_owned(),
        };
        let bytes = manager::terminated(value).map_err(|cause| Error::SecretRead { cause })?;
        let mut edits = vec![("--password", bytes)];
        for (field, flag) in [
            (record.fields.username.as_ref(), "--username"),
            (record.fields.url.as_ref(), "--url"),
            (record.fields.notes.as_ref(), "--notes"),
        ] {
            if let Some(field) = field {
                let bytes = manager::field_terminated(field)
                    .map_err(|cause| Error::SecretRead { cause })?;
                edits.push((flag, bytes));
            }
        }
        // All of them before the first is sent, so a refusal leaves the account
        // as it was.
        for (flag, bytes) in &edits {
            keeps(address, flag, bytes)?;
        }
        for (flag, bytes) in &edits {
            self.edit(address, &name, flag, bytes)?;
        }
        Ok(())
    }

    /// The memory, as the password of the companion account, created where it
    /// is absent.
    fn write_memory(&self, address: &str, memory: &Secret) -> Result<()> {
        let companion = companion_of(address);
        let name = match self.account(&companion)? {
            Some(account) if account.id != UNSAVED_ID => account.id,
            _ => companion.clone(),
        };
        let bytes = manager::terminated(memory).map_err(|cause| Error::SecretRead { cause })?;
        self.edit(&companion, &name, "--password", &bytes)
    }

    /// One invocation, with the askpass that answers nothing.
    fn invoke(&self, arguments: &[String], payload: Option<&[u8]>) -> Result<std::process::Output> {
        log(
            self.progress,
            &format!("safix: lpass {}", arguments.join(" ")),
        );
        manager::run(
            &self.program,
            arguments,
            &[("LPASS_ASKPASS", OsStr::new("false"))],
            payload,
        )
        .map_err(|cause| Error::ManagerUnavailable {
            store: STORE,
            target: TARGET,
            program: self.program.display().to_string(),
            variable: LPASS_OVERRIDE,
            cause,
        })
    }
}

/// Why a value holding a NUL byte is not written.
const NUL_REFUSED: &str = "lpass edit keeps only the bytes before the first NUL it reads, so \
     what LastPass stored would be shorter than the value";

/// Why a url without a scheme is not sent.
const SCHEMELESS_REFUSED: &str = "lpass puts http:// in front of a url that names no scheme, so \
     the url LastPass stored would differ from the declared one on every run";

/// Whether `lpass edit` would store these bytes as they are.
fn keeps(address: &str, flag: &str, bytes: &[u8]) -> Result<()> {
    let (why, instead) = if bytes.contains(&0) {
        // `edit_account` keeps `strlen` of what it read.
        (
            NUL_REFUSED,
            "Store a value without a NUL byte, or keep this one out of LastPass",
        )
    } else if flag == "--url" && !bytes.windows(3).any(|run| run == b"://") {
        (
            SCHEMELESS_REFUSED,
            "Declare the url with its scheme, as in https://grafana.example",
        )
    } else {
        return Ok(());
    };
    Err(Error::ManagerChangeRefused {
        store: STORE,
        address: address.to_owned(),
        why,
        instead: instead.to_owned(),
    })
}

impl StoreEndpoint for LastPass<'_> {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the LastPass vault lpass is logged in to")
    }

    fn is_companion(&self, address: &str) -> bool {
        address.ends_with(STATE_SUFFIX)
    }
}

impl Endpoint for LastPass<'_> {
    fn target(&self) -> &'static str {
        TARGET
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }

    /// The account's password and its three fields, from one `show`.
    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        let Some(account) = self.account(address)? else {
            return Ok(None);
        };
        if account.id != UNSAVED_ID {
            self.ids
                .borrow_mut()
                .insert(address.to_owned(), account.id.clone());
        }
        let value = account
            .password
            .map(|Concealed(secret)| secret)
            .filter(|secret| !secret.is_empty());
        Ok(Some(Reading {
            record: Record {
                value,
                fields: ResolvedFields {
                    username: manager::held(account.username),
                    url: manager::held(account.url),
                    notes: manager::held(account.note),
                    tags: Vec::new(),
                },
            },
            memory: None,
        }))
    }

    /// The companion account's password.
    fn recall(&self, address: &str) -> Option<Secret> {
        self.account(&companion_of(address))
            .ok()
            .flatten()
            .and_then(|account| account.password)
            .map(|Concealed(secret)| secret)
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        self.write_account(address, record, existing)?;
        if let Some(memory) = memory {
            self.write_memory(address, memory)?;
        }
        self.flush(address)
    }

    /// The memory, as the companion account's password.
    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        self.write_memory(address, memory)?;
        self.flush(address)
    }

    /// Every account in the folders the declared addresses live in.
    ///
    /// An address at the vault's root contributes no folder: listing the root
    /// would list the whole vault, and an account nobody declared outside
    /// safix's folders is the operator's own business.
    fn list(&self) -> Result<Vec<String>> {
        let mut found = Vec::new();
        for folder in &self.folders {
            let arguments = words(&["ls", "--sync=no", "--color=never", "--format=%aN", folder]);
            let finished = self.invoke(&arguments, None)?;
            if !finished.status.success() {
                return Err(failed(
                    folder,
                    &arguments,
                    manager::trimmed(&finished.stderr),
                ));
            }
            found.extend(
                String::from_utf8_lossy(&finished.stdout)
                    .lines()
                    .filter(|line| !line.is_empty() && !line.ends_with('/'))
                    .map(str::to_owned),
            );
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    fn claims(&self, address: &str) -> Vec<String> {
        vec![address.to_owned(), companion_of(address)]
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        Error::ManagerItemAbsent {
            store: STORE,
            target: TARGET,
            mapping: mapping.to_owned(),
            address: address.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::ManagerItemAmbiguous { .. })
    }

    fn failed(&self, address: &str, output: String) -> Error {
        failed(address, &[String::from("<the safix write path>")], output)
    }
}

/// An argument vector, as owned words.
fn words(arguments: &[&str]) -> Vec<String> {
    arguments.iter().map(|word| (*word).to_owned()).collect()
}

/// What a finished command said, on either stream.
fn said(finished: &std::process::Output) -> String {
    let complaint = manager::trimmed(&finished.stderr);
    if complaint.is_empty() {
        manager::trimmed(&finished.stdout)
    } else {
        complaint
    }
}

/// The command's refusal over one address.
fn failed(address: &str, arguments: &[String], output: String) -> Error {
    Error::ManagerCommandFailed {
        store: STORE,
        address: address.to_owned(),
        arguments: arguments.join(" "),
        output,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Silent;

    fn vault(addresses: &[&str]) -> LastPass<'static> {
        LastPass::new(
            addresses
                .iter()
                .enumerate()
                .map(|(at, address)| (format!("m{at}"), (*address).to_owned()))
                .collect(),
            &Silent,
        )
    }

    #[test]
    fn the_folders_listed_are_those_of_the_declared_addresses() {
        let store = vault(&["safix/grafana", "safix/deck", "team/db/root", "loose"]);
        assert_eq!(
            store.folders.iter().map(String::as_str).collect::<Vec<_>>(),
            ["safix", "team/db"]
        );
    }

    #[test]
    fn the_companion_sits_beside_the_account_and_is_recognised_as_one() {
        let store = vault(&["safix/grafana"]);
        assert_eq!(
            companion_of("safix/grafana"),
            "safix/grafana.safix-sync-state"
        );
        assert!(store.is_companion("safix/other.safix-sync-state"));
        assert!(!store.is_companion("safix/grafana"));
    }

    #[test]
    fn what_lpass_would_store_changed_is_refused() {
        let refused = |flag, bytes: &[u8]| {
            matches!(
                keeps("safix/grafana", flag, bytes),
                Err(Error::ManagerChangeRefused { .. })
            )
        };
        assert!(refused("--password", b"a\0b\n"));
        assert!(refused("--notes", b"a\0b\n"));
        assert!(refused("--url", b"grafana.example.invalid\n"));
        assert!(!refused("--url", b"https://grafana.example.invalid\n"));
        assert!(!refused("--password", b"grafana.example.invalid\n"));
    }
}
