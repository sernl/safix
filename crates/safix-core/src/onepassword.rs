//! The 1Password service, and the whole of how `sync` and `audit` reach it.
//!
//! One transport: the service's own command, under whatever session the
//! operator's own environment already carries. Every value and every declared
//! field travels standard input as one JSON object; what travels an argument
//! vector is the vault and item identifiers or names, the account shorthand and
//! `op`'s own flags. No `field=value` assignment statement is ever spelled — 1Password's
//! own documentation states that such a statement is recorded in shell history
//! and can be visible to other processes — and no session token is ever placed
//! in an argument vector, because a process's arguments are readable by every
//! user on the machine while its environment is not.
//!
//! # These facts are documented rather than measured, which is the difference
//! from [`crate::store`]
//!
//! The hermetic suite imitates the published JSON shapes. The protected
//! service job exercises the pinned client without adding an unfree package
//! or a network requirement to the flake.
//!
//! - an item prints as `{ id, title, category, tags: [..], urls: [{ label,
//!   primary, href }], fields: [{ id, type, purpose, label, value }] }`, with
//!   further members this version does not name.
//! - `--reveal` is what makes a concealed field's value appear in that JSON
//!   instead of a placeholder.
//! - `--format json` is the machine-readable form of every read.
//! - `op item create -` and `op item edit ID` take the whole item as one JSON
//!   object on standard input, which is the only write form safix uses.
//! - the item's `urls[]` entry is the autofill website; the `url` *field type*
//!   is explicitly not used for autofill, so a declared url goes to `urls[]`
//!   and a declared url written anywhere else would be a field safix wrote and
//!   nobody sees.
//! - the client warns that JSON edits can lose passkeys. Preserving the
//!   members returned by `op` does not guarantee that it returned everything.
//!
//! # The refusals this transport does not have
//!
//! There is no analogue of [`Error::ValueSpansLines`], and the absence is
//! deliberate: that refusal is a `keepassxc-cli` limitation — `--password-prompt`
//! reads one line — rather than a truth about secrets, and this transport's
//! standard-input payload carries a multi-line value whole. [`CAPABILITIES`]
//! states that positively, as `multiline: true`, so nobody adds the refusal back
//! by analogy.
//!
//! There is no analogue of [`Error::FieldUnsupported`] or
//! [`Error::FieldSourceInArgv`] either, and for the same kind of reason: all four
//! fields cross on the one channel the value crosses, so both refusals are
//! unreachable for this target. They are reachable for keepassxc, which is why
//! the capability table exists rather than a shared default.
//!
//! # The memory is a concealed field of the mapped item
//!
//! A `two-way` mapping's last agreement is [`STATE_FIELD`], a `CONCEALED` custom
//! field on the item itself, carrying the shared agreement record, the
//! line [`crate::agreement`] describes. So this target reserves no item name and
//! has no reserved-name refusal: keepassxc's companion entry exists only because
//! `keepassxc-cli` cannot write a custom attribute on any verb, and `op` can.

use std::cell::{Cell, Ref, RefCell};
use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::endpoint::{
    self, Capabilities, Channel, Endpoint, Existing, Field, Record, ResolvedFields,
};
use crate::enroll::custody;
use crate::error::{Error, Result};
use crate::model::{OnePassword as Mirror, OnePasswordMapping, OnePasswordMode};
use crate::progress::{Progress, log};
use crate::secret::Secret;
use crate::sync::Outcome;

/// The environment variable that replaces the 1Password command, for checks.
///
/// The seam [`crate::enroll::custody`] establishes for every program safix
/// shells to, resolved through that module's own rule rather than a second copy
/// of it. It is the only way a check reaches this transport at all, because the
/// real program is one no check may run.
pub const OP_OVERRIDE: &str = "SAFIX_OP";

/// The custom field a `two-way` mapping records its last agreement in.
///
/// On the mapped item rather than beside it, which is what makes this target
/// reserve no name: a consumer may declare any item they like, because safix
/// claims a field of it rather than a sibling of it.
pub const STATE_FIELD: &str = "safix-sync-state";

const CREATED: &str = "safix-created";

/// What this transport can carry beside a value, and what shape of value its
/// channel accepts.
///
/// The other half of `modules/flake/safix/fields.nix`'s `channels.onepassword`,
/// which is what the nix half refuses a declaration against. Every row is
/// [`Channel::Stdin`] and `multiline` is true because the whole item is one JSON
/// object on standard input: there is one channel, it carries everything, and it
/// carries a newline.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Stdin,
    multiline: true,
};

/// The two variables whose presence makes `op` talk to a Connect server.
///
/// 1Password's reference (<https://www.1password.dev/connect/cli/>, fetched
/// 2026-12-24) says their presence tells the command to use the Connect server,
/// and that they take precedence over `OP_SERVICE_ACCOUNT_TOKEN`. safix never
/// reads either value; it asks only whether both are set, and `op` inherits them
/// from the operator's environment.
pub const CONNECT_VARIABLES: [&str; 2] = ["OP_CONNECT_HOST", "OP_CONNECT_TOKEN"];

/// Why a mode that writes 1Password is refused under a Connect server.
pub const CONNECT_READ_ONLY: &str = "OP_CONNECT_HOST and OP_CONNECT_TOKEN are set, so op talks \
     to a Connect server, and 1Password documents op run, op inject, op read and op item get \
     --format json as the commands that work there: none of them creates or edits an item";

/// Whether the operator's environment points `op` at a Connect server.
#[must_use]
pub fn under_connect() -> bool {
    CONNECT_VARIABLES
        .iter()
        .all(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Refuse every chosen mapping whose mode writes 1Password when `op` talks to a
/// Connect server, before anything is read.
///
/// # Errors
///
/// [`Error::ManagerModeRefused`] naming the first such mapping.
pub fn admit_under_connect<'m>(
    chosen: impl IntoIterator<Item = &'m OnePasswordMapping>,
) -> Result<()> {
    if !under_connect() {
        return Ok(());
    }
    match chosen
        .into_iter()
        .find(|mapping| mapping.mode != OnePasswordMode::OnePasswordToSafix)
    {
        Some(mapping) => Err(Error::ManagerModeRefused {
            store: "1Password",
            mapping: mapping.id.clone(),
            mode: mapping.mode.as_str().to_owned(),
            why: CONNECT_READ_ONLY,
        }),
        None => Ok(()),
    }
}

/// The wordings `op` refuses an unreachable vault with.
///
/// Classified rather than guessed at from an exit status, because every refusal
/// this command makes exits one: an absent item and an unreachable vault are
/// different faults with different remedies, and the only thing that tells them
/// apart is the program's own sentence. Checked before [`NOT_AN_ITEM`], because
/// a vault-absent message may carry the word "found" too.
pub const NOT_A_VAULT: [&str; 3] = ["isn't a vault", "no vault matches", "vault not found"];

/// The wordings `op` reports an absent item with, which is an ordinary absence
/// rather than a refusal.
pub const NOT_AN_ITEM: [&str; 3] = ["isn't an item", "no item matches", "item not found"];

/// The category a created item is given.
///
/// A login is what a mapped credential is: it is the category whose built-in
/// fields are the password, the username and the note this target declares, and
/// whose `urls[]` entry the browser fills from.
const CATEGORY: &str = "LOGIN";

/// The service, reached through its own command for the length of one run.
///
/// No `Debug`: the parsed items cached here carry values, and deriving one would
/// print them through the field.
pub struct OnePassword<'a> {
    /// The program, as [`OP_OVERRIDE`] named it or as `op`.
    program: PathBuf,
    /// The account shorthand every invocation names, or none to let the program
    /// resolve its own.
    account: Option<String>,
    /// The vaults the declaration names, in declaration order and without
    /// repeats: what [`Endpoint::list`] enumerates, since the trait asks what
    /// the far side holds without being told where to look.
    vaults: Vec<String>,
    /// The run's own commentary channel.
    progress: &'a dyn Progress,
    /// The item JSON last read per address, which is what the edit leg starts
    /// from.
    items: RefCell<BTreeMap<String, Item>>,
    listings: RefCell<BTreeMap<String, VaultIndex>>,
    limited: Cell<bool>,
    /// The mapping id each declared address belongs to.
    ///
    /// A refusal about a vault names the mapping, and the trait hands this
    /// transport an address rather than a mapping: the declaration knows both,
    /// so the correspondence is taken from it once here rather than threaded
    /// through every read and write.
    declared: BTreeMap<String, (String, bool)>,
}

impl<'a> OnePassword<'a> {
    /// The service the declaration names, not yet asked anything.
    #[must_use]
    pub fn new(mirror: &Mirror, progress: &'a dyn Progress) -> Self {
        let mut vaults: Vec<String> = Vec::new();
        for mapping in &mirror.mappings {
            if !vaults.iter().any(|held| held == &mapping.onepassword.vault) {
                vaults.push(mapping.onepassword.vault.clone());
            }
        }
        let mut declared = BTreeMap::new();
        for mapping in &mirror.mappings {
            declared.insert(
                mirror.item_of(mapping),
                (mapping.id.clone(), mapping.onepassword.replaces_passkey),
            );
        }
        Self {
            program: op_binary(),
            account: mirror.account.clone(),
            vaults,
            declared,
            progress,
            items: RefCell::new(BTreeMap::new()),
            listings: RefCell::new(BTreeMap::new()),
            limited: Cell::new(false),
        }
    }

    /// What the item at one address holds, and the agreement it remembers.
    ///
    /// The one read of this transport: the value, the four fields and the memory
    /// all arrive in the same JSON object, so there is no second invocation for
    /// fields the way [`crate::store`] has one.
    ///
    /// # Errors
    ///
    /// [`Error::OnePasswordUnavailable`] when the command cannot be run,
    /// [`Error::OnePasswordVaultAbsent`] when the session cannot see the
    /// declared vault, and [`Error::OnePasswordCommandFailed`] if an item
    /// disappeared after listing or the client otherwise refused the read.
    pub fn read_address(&self, id: &str) -> Result<Option<Reading>> {
        let (vault, title) = address(id);
        let arguments = self.item_arguments(id, read_arguments)?;
        let finished = self.run(&arguments, None)?;
        if !finished.status.success() {
            let complaint = trimmed(&String::from_utf8_lossy(&finished.stderr));
            return match self.classify(id, vault, &arguments, &complaint) {
                Some(refusal) => Err(refusal),
                None if !under_connect() && self.index(vault)?.contains_key(title) => {
                    Err(Error::OnePasswordCommandFailed {
                        item: id.to_owned(),
                        arguments: arguments.join(" "),
                        output: "The listed item is no longer available. Run safix audit 1password before retrying.".into(),
                    })
                }
                None => Ok(None),
            };
        }

        // Zeroized when this returns, and parsed twice out of it rather than
        // cloned: a `Secret` has no clone by construction, and the second pass
        // is over a buffer that is wiped either way. One parse answers the
        // comparison and the other is what the edit leg round-trips through.
        let printed = Zeroizing::new(finished.stdout);
        let held: Item = parse(&printed, id, &arguments)?;
        if held.title.as_deref().is_some_and(|name| name != title) {
            return Err(Error::OnePasswordCommandFailed {
                item: id.to_owned(),
                arguments: arguments.join(" "),
                output: "The item was renamed. Run safix audit 1password before retrying.".into(),
            });
        }
        let retained: Item = parse(&printed, id, &arguments)?;
        self.items.borrow_mut().insert(id.to_owned(), retained);
        Ok(Some(Reading::of(held)))
    }

    /// Write the value, the declared fields and — where the mode records one —
    /// the agreement, in one write.
    ///
    /// On edits we retain the members the client returned. A passkey may be
    /// absent from that representation even when the item has one. Against
    /// [`Existing::Absent`] it is a created login item.
    ///
    /// The memory is a parameter rather than a member of [`Record`], because
    /// whether an agreement is recorded is the mode's answer rather than the far
    /// side's: [`Endpoint::write`] passes none, and the converging run that
    /// knows the mode passes one.
    ///
    /// # Errors
    ///
    /// [`Error::NoValueRead`] when the record carries no value,
    /// [`Error::OnePasswordUnavailable`] when the command cannot be run,
    /// [`Error::OnePasswordVaultAbsent`] when the session cannot see the vault,
    /// and [`Error::OnePasswordCommandFailed`] when a write fails or cannot
    /// be confirmed.
    pub fn write_address(
        &mut self,
        id: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = record.value.as_ref() else {
            return Err(Error::NoValueRead);
        };
        self.check_write(id, record)?;
        let (vault, title) = address(id);
        let arguments = match existing {
            Existing::Absent => create_arguments(self.account.as_deref(), vault, title),
            Existing::Present => self.item_arguments(id, edit_arguments)?,
        };

        // Retain the original edit base; a newer revision invalidates the decision.
        let base = match existing {
            Existing::Absent => None,
            Existing::Present => Some(
                self.items
                    .borrow_mut()
                    .remove(id)
                    .ok_or(Error::NoValueRead)?,
            ),
        };
        if let Some(original) = &base
            && original.rest.contains_key("version")
        {
            self.read_address(id)?;
            let latest = self.items.borrow_mut().remove(id);
            if latest.as_ref().is_none_or(|item| {
                item.id != original.id || item.rest.get("version") != original.rest.get("version")
            }) {
                return Err(Error::OnePasswordCommandFailed {
                    item: id.to_owned(), arguments: arguments.join(" "),
                    output: "The item changed after it was read. Run safix audit 1password before retrying.".into(),
                });
            }
        }
        let payload = Payload {
            title,
            base: base.as_ref(),
            value,
            fields: &record.fields,
            memory,
        };
        let finished = self.run(&arguments, Some(&payload))?;
        // The cached copy is now a description of an item that no longer holds
        // what it says, so it is gone rather than stale.
        self.items.borrow_mut().remove(id);
        if finished.status.success() {
            let confirmed = self.read_address(id)?;
            self.items.borrow_mut().remove(id);
            if confirmed.is_some_and(|held| {
                held.record.value.is_some_and(|actual| actual.equals(value))
                    && record.fields.diff(&held.record.fields).is_empty()
                    && memory.is_none_or(|expected| {
                        held.memory.is_some_and(|actual| actual.equals(expected))
                    })
            }) {
                return Ok(());
            }
            return Err(Error::OnePasswordCommandFailed {
                item: id.to_owned(), arguments: arguments.join(" "),
                output: "Read-back did not confirm the write. Run safix audit 1password before retrying.".into(),
            });
        }
        let complaint = trimmed(&String::from_utf8_lossy(&finished.stderr));
        Err(self
            .classify(id, vault, &arguments, &complaint)
            .unwrap_or_else(|| Error::OnePasswordCommandFailed {
                item: id.to_owned(),
                arguments: arguments.join(" "),
                output: diagnostic(&complaint),
            }))
    }

    /// Every item the declared vaults hold, as `<vault>/<title>`.
    ///
    /// Titles only, which is the whole of what the lingering report reads: no
    /// field of an unmapped item is ever requested, so an item no mapping
    /// declares contributes its name and nothing else.
    ///
    /// # Errors
    ///
    /// The program's own refusal to enumerate one declared vault.
    pub fn items_under(&self, vault: &str) -> Result<Vec<String>> {
        Ok(self
            .index(vault)?
            .keys()
            .map(|title| format!("{vault}/{title}"))
            .collect())
    }

    fn item_arguments(
        &self,
        id: &str,
        command: fn(Option<&str>, &str, &str) -> Vec<String>,
    ) -> Result<Vec<String>> {
        let (vault, title) = address(id);
        let account = self.account.as_deref();
        if under_connect() {
            return Ok(command(account, vault, title));
        }
        match self.index(vault)?.get(title) {
            Some(Some(ids)) => Ok(command(account, &ids.vault.id, &ids.id)),
            Some(None) => Err(Error::OnePasswordCommandFailed {
                item: id.to_owned(),
                arguments: list_arguments(account, vault).join(" "),
                output: "Several items have that title. Give each a unique title before retrying."
                    .into(),
            }),
            // Confirm absence with the client, including after a create: the listing predates it.
            None => Ok(command(account, vault, title)),
        }
    }

    fn index(&self, vault: &str) -> Result<Ref<'_, VaultIndex>> {
        if !self.listings.borrow().contains_key(vault) {
            let index = self.list_vault(vault)?;
            self.listings.borrow_mut().insert(vault.to_owned(), index);
        }
        Ref::filter_map(self.listings.borrow(), |vaults| vaults.get(vault))
            .map_err(|_| Error::NoValueRead)
    }

    fn list_vault(&self, vault: &str) -> Result<VaultIndex> {
        let arguments = list_arguments(self.account.as_deref(), vault);
        let finished = self.run(&arguments, None)?;
        if !finished.status.success() {
            let complaint = trimmed(&String::from_utf8_lossy(&finished.stderr));
            return Err(self
                .classify(vault, vault, &arguments, &complaint)
                .unwrap_or(Error::OnePasswordCommandFailed {
                    item: vault.to_owned(),
                    arguments: arguments.join(" "),
                    output: diagnostic(&complaint),
                }));
        }
        let listed: Vec<Listed> = serde_json::from_slice(&finished.stdout).map_err(|_| {
            Error::OnePasswordCommandFailed {
                item: vault.to_owned(),
                arguments: arguments.join(" "),
                output: "Unexpected listing JSON. Check op --version and install CLI 2.".into(),
            }
        })?;
        let mut index = VaultIndex::new();
        for item in listed {
            index
                .entry(item.title)
                .and_modify(|matching| *matching = None)
                .or_insert(Some(item.ids));
        }
        Ok(index)
    }

    /// Which refusal one non-zero exit is, or none where it is an ordinary
    /// absence.
    ///
    /// The vault is judged first for the reason [`NOT_A_VAULT`] records.
    fn classify(
        &self,
        id: &str,
        vault: &str,
        arguments: &[String],
        complaint: &str,
    ) -> Option<Error> {
        let lowered = complaint.to_lowercase();
        if NOT_A_VAULT.iter().any(|wording| lowered.contains(wording)) {
            return Some(Error::OnePasswordVaultAbsent {
                mapping: self
                    .declared
                    .get(id)
                    .map_or_else(|| id.to_owned(), |(name, _)| name.clone()),
                vault: vault.to_owned(),
                output: "Check vault access with op vault list.".into(),
            });
        }
        if NOT_AN_ITEM.iter().any(|wording| lowered.contains(wording)) {
            return None;
        }
        Some(Error::OnePasswordCommandFailed {
            item: id.to_owned(),
            arguments: arguments.join(" "),
            output: diagnostic(complaint),
        })
    }

    /// One invocation, with all three descriptors set explicitly and the payload
    /// — when there is one — written to standard input before anything is read
    /// back.
    ///
    /// Standard input is a pipe for a write and closed for a read, rather than
    /// inherited in either case: a command that inherited this process's own
    /// standard input could read an operator's terminal, which is not a channel
    /// safix hands to a child.
    fn run(&self, arguments: &[String], payload: Option<&Payload<'_>>) -> Result<Output> {
        if self.limited.get() {
            return Err(Error::OnePasswordRateLimited);
        }
        let encoded = payload
            .map(|payload| {
                let mut bytes = Zeroizing::new(Vec::new());
                payload
                    .write_to(&mut *bytes)
                    .map_err(|cause| Error::DocumentOperation {
                        operation: "encode 1Password value",
                        path: "1Password item".into(),
                        cause: cause.to_string(),
                    })?;
                Ok::<_, Error>(bytes)
            })
            .transpose()?;
        let mut child = Command::new(&self.program)
            .args(arguments)
            .env_remove("OP_INCLUDE_ARCHIVE")
            .stdin(if payload.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|cause| Error::OnePasswordUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;

        let written = if let Some(encoded) = &encoded {
            match child.stdin.take() {
                Some(mut stdin) => stdin.write_all(encoded).and_then(|()| stdin.flush()),
                None => Err(io::Error::other("1Password input pipe is unavailable")),
            }
        } else {
            Ok(())
        };

        let output = child
            .wait_with_output()
            .map_err(|cause| Error::OnePasswordUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if message.contains("rate limit")
                || message.contains("too many requests")
                || message.split_whitespace().any(|word| word == "429")
            {
                self.limited.set(true);
                return Err(Error::OnePasswordRateLimited);
            }
        }
        written.map_err(|cause| Error::SecretRead { cause })?;
        Ok(output)
    }
}

impl OnePassword<'_> {
    /// The session preflight, once per run and before any side is read.
    ///
    /// Before any side is read for the reason the database's terminal check is:
    /// a run that discovered a signed-out session partway through would already
    /// have decrypted safix's side of every mapping it had reached.
    ///
    /// # Errors
    ///
    /// [`Error::OnePasswordUnavailable`] when the command cannot be run, and
    /// [`Error::OnePasswordSignedOut`] when the session does not answer.
    pub fn preflight(&mut self) -> Result<()> {
        // `op whoami` is not among the commands 1Password documents for a
        // Connect server, so there the first read is the session's test.
        if under_connect() {
            log(
                self.progress,
                "safix: op talks to a Connect server; whoami is skipped",
            );
            return Ok(());
        }
        let arguments = whoami_arguments(self.account.as_deref());
        log(self.progress, &format!("safix: op {}", arguments.join(" ")));
        let finished = self.run(&arguments, None)?;
        if finished.status.success() {
            return Ok(());
        }
        Err(Error::OnePasswordSignedOut {
            account: self.account.clone(),
            output: diagnostic(&String::from_utf8_lossy(&finished.stderr)),
        })
    }
}

impl Endpoint for OnePassword<'_> {
    fn target(&self) -> &'static str {
        "1password"
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES.clone()
    }

    /// The value, the fields beside it and the memory, in one read.
    ///
    /// `declared` decides nothing here: one `item get` answers the value, all
    /// four fields and the memory together, so there is no second invocation
    /// for a mapping that declares a field and none to skip for a mapping that
    /// declares none.
    fn read(&self, id: &str, _declared: &ResolvedFields) -> Result<Option<endpoint::Reading>> {
        Ok(self.read_address(id)?.map(|reading| endpoint::Reading {
            record: reading.record,
            memory: reading.memory,
        }))
    }

    fn check_write(&self, id: &str, record: &Record) -> Result<()> {
        if record.value.as_ref().is_some_and(Secret::is_empty) {
            return Err(Error::EmptyValue);
        }
        self.check_remember(id)
    }

    fn check_remember(&self, id: &str) -> Result<()> {
        let items = self.items.borrow();
        let Some(item) = items.get(id) else {
            return Ok(());
        };
        let declaration = self.declared.get(id);
        if declaration.is_some_and(|(_, accepted)| *accepted)
            || item
                .category
                .as_deref()
                .is_some_and(|category| !category.eq_ignore_ascii_case(CATEGORY))
        {
            return Ok(());
        }
        if let Some(marker) = item
            .fields
            .iter()
            .find(|field| field.label.as_deref() == Some(CREATED))
            && let Some(value) = &marker.value
            && value.0.equals(&Secret::read_from(&mut "yes".as_bytes())?)
        {
            return Ok(());
        }
        Err(Error::OnePasswordPasskeyRisk {
            mapping: declaration.map_or_else(|| id.to_owned(), |(name, _)| name.clone()),
        })
    }

    /// The value, its declared fields and the memory, in one round-trip edit.
    fn write(
        &mut self,
        id: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        self.write_address(id, record, existing, memory)
    }

    /// The memory, on the item the value came from.
    ///
    /// Take the password from the cached edit base. Another read here would
    /// replace the original revision before the check in `write_address`.
    fn remember(&mut self, id: &str, memory: &Secret, declared: ResolvedFields) -> Result<()> {
        let value = self
            .items
            .borrow_mut()
            .get_mut(id)
            .and_then(|item| {
                item.fields.iter_mut().rev().find(|field| {
                    field.purpose.as_deref() == Some("PASSWORD") && field.value.is_some()
                })
            })
            .and_then(|field| field.value.take())
            .map(|held| held.0)
            .ok_or(Error::NoValueRead)?;
        let carried = Record {
            value: Some(value),
            fields: declared,
        };
        self.write_address(id, &carried, Existing::Present, Some(memory))
    }

    /// Every item the declared vaults hold, as `<vault>/<title>`, sorted; none
    /// under a Connect server, where `op item list` is not documented to work.
    fn list(&self) -> Result<Vec<String>> {
        if under_connect() {
            return Ok(Vec::new());
        }
        let mut found = Vec::new();
        for vault in &self.vaults {
            found.extend(self.items_under(vault)?);
        }
        found.sort();
        Ok(found)
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        let (vault, item) = self::address(address);
        let (vault, item) = (vault.to_owned(), item.to_owned());
        let mapping = mapping.to_owned();
        match existing {
            Existing::Absent => Error::OnePasswordItemAbsent {
                mapping,
                vault,
                item,
                mode,
            },
            Existing::Present => Error::OnePasswordItemEmpty {
                mapping,
                vault,
                item,
                mode,
            },
        }
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::OnePasswordRateLimited)
    }

    fn failed(&self, address: &str, output: String) -> Error {
        Error::OnePasswordCommandFailed {
            item: address.to_owned(),
            arguments: String::from("<the safix write path>"),
            output,
        }
    }
}

/// What one item was found holding: the comparison's answer, and the agreement
/// the item remembers.
///
/// Two things out of one read rather than two reads, because they are two
/// members of one JSON object.
pub struct Reading {
    /// The value and the fields, as every target reports them.
    pub record: Record,
    /// The line [`STATE_FIELD`] carries, or none where the item carries no such
    /// field or an unreadable one.
    pub memory: Option<Secret>,
}

impl Reading {
    /// The record and the memory, taken out of the parsed item.
    fn of(item: Item) -> Self {
        let mut value = None;
        let mut fields = ResolvedFields::default();
        let mut memory = None;

        for field in item.fields {
            let named_state = field.id.as_deref() == Some(STATE_FIELD)
                || field.label.as_deref() == Some(STATE_FIELD);
            let Some(held) = field.value else {
                continue;
            };
            match field.purpose.as_deref() {
                Some("PASSWORD") => value = Some(held.0),
                Some("USERNAME") => fields.username = Some(Field::Resolved(held.0)),
                Some("NOTES") => fields.notes = Some(Field::Resolved(held.0)),
                _ if named_state => memory = Some(held.0),
                _ => {}
            }
        }

        // The autofill website, which is where a declared url is written and
        // therefore where one is compared from.
        if let Some(first) = item.urls.first()
            && let Ok(href) = Secret::read_from(&mut first.href.as_bytes())
        {
            fields.url = Some(Field::Resolved(href));
        }
        for tag in &item.tags {
            if let Ok(carried) = Secret::read_from(&mut tag.as_bytes()) {
                fields.tags.push(Field::Resolved(carried));
            }
        }

        Self {
            record: Record { value, fields },
            memory,
        }
    }
}

/// The 1Password command [`OP_OVERRIDE`] names, or `op`.
#[must_use]
pub fn op_binary() -> PathBuf {
    custody::named(OP_OVERRIDE, "op")
}

/// The vault and the item title one address names.
///
/// The address is `<vault>/<title>`, built by [`Mirror::item_of`] and split back
/// apart here at the first separator. The vault is what may not carry one, and
/// that is the service's own constraint rather than safix's: an `op://` secret
/// reference is `op://<vault>/<item>/<field>`, so 1Password's own addressing
/// already reserves the separator in a vault name. An item title may carry as
/// many as it likes.
#[must_use]
fn address(id: &str) -> (&str, &str) {
    id.split_once('/').unwrap_or((id, ""))
}

/// The argument vector the session preflight is asked through.
#[must_use]
pub fn whoami_arguments(account: Option<&str>) -> Vec<String> {
    let mut arguments = account_arguments(account);
    arguments.push(String::from("whoami"));
    arguments.push(String::from("--format"));
    arguments.push(String::from("json"));
    arguments
}

/// The argument vector one item is read through.
///
/// `--reveal` because the value is concealed and a placeholder is not a value;
/// `--vault` because a service account's `item get` requires it, and because an
/// unqualified title would resolve against whatever vault the session happens to
/// reach.
#[must_use]
pub fn read_arguments(account: Option<&str>, vault: &str, item: &str) -> Vec<String> {
    let mut arguments = account_arguments(account);
    arguments.extend([
        String::from("item"),
        String::from("get"),
        item.to_owned(),
        String::from("--vault"),
        vault.to_owned(),
        String::from("--format"),
        String::from("json"),
        String::from("--reveal"),
    ]);
    arguments
}

/// The argument vector a new item is created through.
///
/// The trailing `-` is what makes the whole item arrive on standard input. No
/// `field=value` assignment appears here or anywhere else in this module.
#[must_use]
pub fn create_arguments(account: Option<&str>, vault: &str, item: &str) -> Vec<String> {
    let mut arguments = account_arguments(account);
    arguments.extend([
        String::from("item"),
        String::from("create"),
        String::from("--vault"),
        vault.to_owned(),
        String::from("--category"),
        String::from("login"),
        String::from("--title"),
        item.to_owned(),
        String::from("-"),
    ]);
    arguments
}

/// The argument vector an existing item is edited through.
#[must_use]
pub fn edit_arguments(account: Option<&str>, vault: &str, item: &str) -> Vec<String> {
    let mut arguments = account_arguments(account);
    arguments.extend([
        String::from("item"),
        String::from("edit"),
        item.to_owned(),
        String::from("--vault"),
        vault.to_owned(),
    ]);
    arguments
}

/// The argument vector one vault's items are enumerated through.
#[must_use]
pub fn list_arguments(account: Option<&str>, vault: &str) -> Vec<String> {
    let mut arguments = account_arguments(account);
    arguments.extend([
        String::from("item"),
        String::from("list"),
        String::from("--vault"),
        vault.to_owned(),
        String::from("--format"),
        String::from("json"),
    ]);
    arguments
}

/// The account prefix every invocation carries when one is declared, and
/// nothing when none is.
///
/// A shorthand is not a credential: it names which account, where the session
/// material that proves it lives in the environment.
#[must_use]
fn account_arguments(account: Option<&str>) -> Vec<String> {
    match account {
        Some(account) => vec![String::from("--account"), account.to_owned()],
        None => Vec::new(),
    }
}

/// One item, as the documented JSON prints it, with everything this version does
/// not understand retained.
///
/// No `Debug`: [`ItemField::value`] carries values.
#[derive(Deserialize)]
struct Item {
    /// The item's own identifier, which safix neither chooses nor changes.
    #[serde(default)]
    id: Option<String>,
    /// The title, which is the half of the address the declaration names.
    #[serde(default)]
    title: Option<String>,
    /// The category, which safix sets on a created item and never changes on an
    /// existing one.
    #[serde(default)]
    category: Option<String>,
    /// The item's own tags, which is where a declared `tags` field lives.
    #[serde(default)]
    tags: Vec<String>,
    /// The autofill websites, of which the first is where a declared `url`
    /// lives.
    #[serde(default)]
    urls: Vec<Website>,
    /// Every field, built-in and custom alike.
    #[serde(default)]
    fields: Vec<ItemField>,
    /// Unknown members returned by the client, retained in the outgoing JSON.
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// One autofill website of an item.
#[derive(Deserialize)]
struct Website {
    /// The label 1Password shows beside it.
    #[serde(default)]
    label: Option<String>,
    /// Whether this is the entry autofill prefers.
    #[serde(default)]
    primary: Option<bool>,
    /// The address itself.
    #[serde(default)]
    href: String,
    /// Every other member, retained for the round trip.
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// One field of an item.
///
/// No `Debug`: [`ItemField::value`] carries a value, including a one-time
/// password of an item no declaration named.
#[derive(Deserialize)]
struct ItemField {
    /// The field's identifier — `password`, `username`, `notesPlain` for the
    /// built-in three, and whatever a custom field was created under.
    #[serde(default)]
    id: Option<String>,
    /// The field's type: `CONCEALED`, `STRING`, `OTP` and the rest.
    #[serde(rename = "type", default)]
    kind: Option<String>,
    /// What the field is for, which is how the built-in three are recognised
    /// rather than by their identifiers.
    #[serde(default)]
    purpose: Option<String>,
    /// The label 1Password shows.
    #[serde(default)]
    label: Option<String>,
    /// The field's own value.
    #[serde(default)]
    value: Option<Concealed>,
    /// Every other member, retained for the round trip.
    #[serde(flatten)]
    rest: Map<String, Value>,
}

// A duplicate title has no unique ID. Never choose one by list order.
type VaultIndex = BTreeMap<String, Option<ItemIds>>;

#[derive(Deserialize)]
struct VaultId {
    id: String,
}

#[derive(Deserialize)]
struct ItemIds {
    id: String,
    vault: VaultId,
}

#[derive(Deserialize)]
struct Listed {
    /// The title, which is the half of the address a mapping declares.
    title: String,
    #[serde(flatten)]
    ids: ItemIds,
}

/// A value inside an item's JSON, held as a [`Secret`] from the moment it is
/// parsed.
///
/// Deliberately not `Serialize`, which [`Secret`]'s own compile-time probes
/// forbid anyway: the payload is streamed through [`Secret::write_json_to`], so
/// a value is encoded where it is written rather than materialised as a
/// `String` some caller could keep.
struct Concealed(Secret);

impl<'de> Deserialize<'de> for Concealed {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(ConcealedVisitor)
    }
}

/// The visitor that turns one JSON string into a [`Concealed`] without an owned
/// `String` in between.
struct ConcealedVisitor;

impl serde::de::Visitor<'_> for ConcealedVisitor {
    type Value = Concealed;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a field value as a JSON string")
    }

    fn visit_str<E>(self, held: &str) -> std::result::Result<Concealed, E>
    where
        E: serde::de::Error,
    {
        Secret::read_from(&mut held.as_bytes())
            .map(Concealed)
            .map_err(E::custom)
    }
}

/// Where one member of the payload's value comes from.
///
/// Two shapes because provenance is in the type on this transport too: a
/// declared literal is a public string out of a world-readable store, and
/// everything else is a [`Secret`] with no egress that yields bytes.
enum Source<'a> {
    /// A string out of the declaration, or out of the item's own public
    /// metadata.
    Text(&'a str),
    /// A value.
    Held(&'a Secret),
}

impl Source<'_> {
    /// Write this value as a JSON string.
    fn write_to<W: io::Write>(&self, sink: &mut W) -> io::Result<()> {
        match self {
            Self::Text(text) => serde_json::to_writer(sink, text).map_err(io::Error::other),
            Self::Held(secret) => secret.write_json_to(sink),
        }
    }

    /// The source one resolved field is, which is the provenance the declaration
    /// gave it.
    fn of(field: &Field) -> Source<'_> {
        match field {
            Field::Literal(text) => Source::Text(text),
            Field::Resolved(secret) => Source::Held(secret),
        }
    }
}

/// One field of the payload being written: the object the item already carries,
/// when it carries one, and the value safix puts in it, when safix names one.
struct Carried<'a> {
    /// The field as the item already holds it, whose identifier, type, purpose,
    /// label and unrecognised members are written back.
    base: Option<&'a ItemField>,
    /// The identifier, type, purpose and label to write when there is no base
    /// to take them from.
    shape: Shape<'a>,
    /// The value safix writes, or none to write the base's own.
    value: Option<Source<'a>>,
}

/// What a field safix creates says about itself.
struct Shape<'a> {
    /// The field's identifier.
    id: &'a str,
    /// The field's type.
    kind: &'a str,
    /// What the field is for, for the built-in three.
    purpose: Option<&'a str>,
}

/// The whole item, as one JSON object on standard input.
///
/// Streamed rather than serialized: a `Serialize` implementation would have to
/// hand serde a `&str` per value, and [`Secret`] has no such egress by
/// construction. So the object is emitted member by member and every value goes
/// through [`Secret::write_json_to`], which encodes into the sink and zeroes its
/// own intermediate.
struct Payload<'a> {
    /// The item's title, which a create names and an edit keeps.
    title: &'a str,
    /// The item as it is now, for the round trip, or none for a create.
    base: Option<&'a Item>,
    /// The value to write.
    value: &'a Secret,
    /// The declared fields, resolved.
    fields: &'a ResolvedFields,
    /// The agreement to record, or none where this mode records none.
    memory: Option<&'a Secret>,
}

impl Payload<'_> {
    /// Write the whole object.
    fn write_to<W: io::Write>(&self, sink: &mut W) -> io::Result<()> {
        let mut members = Members::open(sink)?;
        if let Some(base) = self.base {
            for (key, held) in &base.rest {
                members.json(key, held)?;
            }
            if let Some(id) = &base.id {
                members.json("id", id)?;
            }
        }
        members.json(
            "title",
            self.base
                .and_then(|base| base.title.as_deref())
                .unwrap_or(self.title),
        )?;
        members.json(
            "category",
            self.base
                .and_then(|base| base.category.as_deref())
                .unwrap_or(CATEGORY),
        )?;
        self.write_tags(&mut members)?;
        self.write_urls(&mut members)?;
        self.write_fields(&mut members)?;
        members.close()
    }

    /// The item's tags: the declared ones where the declaration names any, and
    /// the item's own where it names none.
    ///
    /// An undeclared field is not a claim, which is what keeps a write from
    /// deleting a tag nobody declared.
    fn write_tags<W: io::Write>(&self, members: &mut Members<'_, W>) -> io::Result<()> {
        if !self.fields.tags.is_empty() {
            members.begin("tags")?;
            members.sink.write_all(b"[")?;
            for (written, tag) in self.fields.tags.iter().enumerate() {
                if written > 0 {
                    members.sink.write_all(b",")?;
                }
                Source::of(tag).write_to(members.sink)?;
            }
            return members.sink.write_all(b"]");
        }
        match self.base {
            Some(base) if !base.tags.is_empty() => members.json("tags", &base.tags),
            _ => Ok(()),
        }
    }

    /// The item's autofill websites: the declared url in the first entry, and
    /// every other entry untouched.
    ///
    /// The `urls[]` entry rather than a `url`-typed field, because 1Password's
    /// documentation is explicit that the field type is not what autofill reads.
    fn write_urls<W: io::Write>(&self, members: &mut Members<'_, W>) -> io::Result<()> {
        let held = self.base.map_or(&[][..], |base| base.urls.as_slice());
        let Some(declared) = self.fields.url.as_ref() else {
            if held.is_empty() {
                return Ok(());
            }
            members.begin("urls")?;
            return write_array(members.sink, held, |sink, site| {
                write_site(sink, Some(site), None)
            });
        };
        members.begin("urls")?;
        let declared = Source::of(declared);
        if held.is_empty() {
            return write_array(
                members.sink,
                std::slice::from_ref(&declared),
                |sink, href| write_site(sink, None, Some(href)),
            );
        }
        members.sink.write_all(b"[")?;
        for (written, site) in held.iter().enumerate() {
            if written > 0 {
                members.sink.write_all(b",")?;
            }
            write_site(
                members.sink,
                Some(site),
                if written == 0 { Some(&declared) } else { None },
            )?;
        }
        members.sink.write_all(b"]")
    }

    /// The item's fields: the value, the two declared string fields, the
    /// agreement, and every field the declaration does not name written back
    /// exactly as it was.
    fn write_fields<W: io::Write>(&self, members: &mut Members<'_, W>) -> io::Result<()> {
        let mut carried: Vec<Carried<'_>> = Vec::new();
        let mut wrote_value = false;
        let mut wrote_username = false;
        let mut wrote_notes = false;
        let mut wrote_memory = false;

        for field in self.base.map_or(&[][..], |base| base.fields.as_slice()) {
            let names_state = field.id.as_deref() == Some(STATE_FIELD)
                || field.label.as_deref() == Some(STATE_FIELD);
            match field.purpose.as_deref() {
                Some("PASSWORD") => {
                    wrote_value = true;
                    carried.push(Carried {
                        base: Some(field),
                        shape: VALUE_SHAPE,
                        value: Some(Source::Held(self.value)),
                    });
                }
                Some("USERNAME") if self.fields.username.is_some() => {
                    wrote_username = true;
                    carried.push(Carried {
                        base: Some(field),
                        shape: USERNAME_SHAPE,
                        value: self.fields.username.as_ref().map(Source::of),
                    });
                }
                Some("NOTES") if self.fields.notes.is_some() => {
                    wrote_notes = true;
                    carried.push(Carried {
                        base: Some(field),
                        shape: NOTES_SHAPE,
                        value: self.fields.notes.as_ref().map(Source::of),
                    });
                }
                _ if names_state && self.memory.is_some() => {
                    wrote_memory = true;
                    carried.push(Carried {
                        base: Some(field),
                        shape: STATE_SHAPE,
                        value: self.memory.map(Source::Held),
                    });
                }
                // Every other field — a one-time password, a custom section's
                // own entry, a field of a kind this version has never heard of
                // — written back with its value and its unrecognised members
                // exactly as they arrived.
                _ => carried.push(Carried {
                    base: Some(field),
                    shape: VALUE_SHAPE,
                    value: None,
                }),
            }
        }

        if !wrote_value {
            carried.push(Carried {
                base: None,
                shape: VALUE_SHAPE,
                value: Some(Source::Held(self.value)),
            });
        }
        if !wrote_username && self.fields.username.is_some() {
            carried.push(Carried {
                base: None,
                shape: USERNAME_SHAPE,
                value: self.fields.username.as_ref().map(Source::of),
            });
        }
        if !wrote_notes && self.fields.notes.is_some() {
            carried.push(Carried {
                base: None,
                shape: NOTES_SHAPE,
                value: self.fields.notes.as_ref().map(Source::of),
            });
        }
        if !wrote_memory && self.memory.is_some() {
            carried.push(Carried {
                base: None,
                shape: STATE_SHAPE,
                value: self.memory.map(Source::Held),
            });
        }

        if self.base.is_none() {
            carried.push(Carried {
                base: None,
                shape: Shape {
                    id: CREATED,
                    kind: "STRING",
                    purpose: None,
                },
                value: Some(Source::Text("yes")),
            });
        }
        members.begin("fields")?;
        write_array(members.sink, &carried, write_field)
    }
}

/// What the value field of a created item says about itself.
const VALUE_SHAPE: Shape<'static> = Shape {
    id: "password",
    kind: "CONCEALED",
    purpose: Some("PASSWORD"),
};

/// What the username field of a created item says about itself.
const USERNAME_SHAPE: Shape<'static> = Shape {
    id: "username",
    kind: "STRING",
    purpose: Some("USERNAME"),
};

/// What the note field of a created item says about itself.
///
/// `notesPlain` with `purpose: "NOTES"` is the item's own note rather than a
/// custom field that happens to be called one.
const NOTES_SHAPE: Shape<'static> = Shape {
    id: "notesPlain",
    kind: "STRING",
    purpose: Some("NOTES"),
};

/// What the agreement field says about itself.
///
/// `CONCEALED`, because it is a derivative of a value and a person reading their
/// own item has no use for it; and a custom field with no purpose, because it is
/// not one of the item's built-in three.
const STATE_SHAPE: Shape<'static> = Shape {
    id: STATE_FIELD,
    kind: "CONCEALED",
    purpose: None,
};

/// A JSON object being written member by member.
///
/// Held rather than built because the values it carries are secrets: a
/// `serde_json::Value` tree of the payload would be the whole item in owned
/// `String`s.
struct Members<'a, W: io::Write> {
    /// Where the object is written.
    sink: &'a mut W,
    /// Whether any member has been written, which is what decides the comma.
    started: bool,
}

impl<'a, W: io::Write> Members<'a, W> {
    /// Open an object.
    fn open(sink: &'a mut W) -> io::Result<Self> {
        sink.write_all(b"{")?;
        Ok(Self {
            sink,
            started: false,
        })
    }

    /// Start one member, leaving its value to the caller.
    fn begin(&mut self, key: &str) -> io::Result<()> {
        if self.started {
            self.sink.write_all(b",")?;
        }
        self.started = true;
        serde_json::to_writer(&mut *self.sink, key).map_err(io::Error::other)?;
        self.sink.write_all(b":")
    }

    /// One member whose value carries nothing secret.
    fn json<T: serde::Serialize + ?Sized>(&mut self, key: &str, value: &T) -> io::Result<()> {
        self.begin(key)?;
        serde_json::to_writer(&mut *self.sink, value).map_err(io::Error::other)
    }

    /// One member whose value is a secret.
    fn held(&mut self, key: &str, value: &Source<'_>) -> io::Result<()> {
        self.begin(key)?;
        value.write_to(self.sink)
    }

    /// Close the object.
    fn close(self) -> io::Result<()> {
        self.sink.write_all(b"}")
    }
}

/// Write one JSON array, element by element.
fn write_array<W, T>(
    sink: &mut W,
    elements: &[T],
    mut one: impl FnMut(&mut W, &T) -> io::Result<()>,
) -> io::Result<()>
where
    W: io::Write,
{
    sink.write_all(b"[")?;
    for (at, element) in elements.iter().enumerate() {
        if at > 0 {
            sink.write_all(b",")?;
        }
        one(sink, element)?;
    }
    sink.write_all(b"]")
}

/// Write one autofill website: the entry the item already carries, with its
/// address replaced where a declaration names one.
fn write_site<W: io::Write>(
    sink: &mut W,
    base: Option<&Website>,
    href: Option<&Source<'_>>,
) -> io::Result<()> {
    let mut members = Members::open(sink)?;
    if let Some(base) = base {
        for (key, held) in &base.rest {
            members.json(key, held)?;
        }
        match &base.label {
            Some(label) => members.json("label", label)?,
            None => members.json("label", "website")?,
        }
        members.json("primary", &base.primary.unwrap_or(true))?;
    } else {
        members.json("label", "website")?;
        members.json("primary", &true)?;
    }
    match href {
        Some(href) => members.held("href", href)?,
        None => {
            if let Some(base) = base {
                members.json("href", &base.href)?;
            }
        }
    }
    members.close()
}

/// Write one field of the payload.
fn write_field<W: io::Write>(sink: &mut W, carried: &Carried<'_>) -> io::Result<()> {
    let mut members = Members::open(sink)?;
    if let Some(base) = carried.base {
        for (key, held) in &base.rest {
            members.json(key, held)?;
        }
        match &base.id {
            Some(id) => members.json("id", id)?,
            None => members.json("id", carried.shape.id)?,
        }
        match &base.kind {
            Some(kind) => members.json("type", kind)?,
            None => members.json("type", carried.shape.kind)?,
        }
        if let Some(purpose) = &base.purpose {
            members.json("purpose", purpose)?;
        }
        if let Some(label) = &base.label {
            members.json("label", label)?;
        }
    } else {
        members.json("id", carried.shape.id)?;
        members.json("type", carried.shape.kind)?;
        if let Some(purpose) = carried.shape.purpose {
            members.json("purpose", purpose)?;
        }
        members.json("label", carried.shape.id)?;
    }
    match &carried.value {
        Some(value) => members.held("value", value)?,
        None => {
            if let Some(held) = carried.base.and_then(|base| base.value.as_ref()) {
                members.held("value", &Source::Held(&held.0))?;
            }
        }
    }
    members.close()
}

/// One item's JSON, parsed, or the program's answer refused for not being the
/// documented shape.
fn parse(printed: &[u8], id: &str, arguments: &[String]) -> Result<Item> {
    serde_json::from_slice(printed).map_err(|_| Error::OnePasswordCommandFailed {
        item: id.to_owned(),
        arguments: arguments.join(" "),
        output: "Unexpected item JSON. Check op --version and install CLI 2.".into(),
    })
}

// Client errors can quote rejected input. Never echo them, even on a failed write.
fn diagnostic(complaint: &str) -> String {
    let lower = complaint.to_ascii_lowercase();
    if lower.contains("more than one item matches") {
        return "More than one item matches. Give each a unique title before retrying.".into();
    }
    if lower.contains("unknown flag") || lower.contains("unknown command") {
        return "Unsupported 1Password CLI. Check op --version and install CLI 2.".into();
    }
    if lower.contains("locked") {
        return "Unlock the 1Password desktop app and retry op whoami.".into();
    }
    "Check op whoami, sign in with op signin if needed, and check vault permissions.".into()
}

/// A complaint without the newline the command's own prints end with.
fn trimmed(complaint: &str) -> String {
    complaint.trim_end_matches('\n').to_owned()
}

// ── what a run over this target reports ──
//
// The converge itself is [`crate::converge`]'s, shared with every store
// target; what stays here is this target's selection and the shape of its
// report.

/// One mapping's line in a run's report.
pub struct Converged {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges.
    pub mode: OnePasswordMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The 1Password endpoint, as `<vault>/<item>`.
    pub item: String,
    /// What happened.
    pub outcome: Outcome,
}

/// Everything a run judged, and what it found beside it.
pub struct Report {
    /// The account the run named, or none where the declaration names none.
    pub account: Option<String>,
    /// One entry per declared mapping, in declaration order. Every declared
    /// mapping is here, whatever happened to it.
    pub converged: Vec<Converged>,
    /// Items in a declared vault that no declared mapping names.
    ///
    /// Information rather than a finding: no mode deletes an item, so a mapping
    /// that was removed leaves its last value behind on purpose, and only a
    /// person removes it.
    pub lingering: Vec<String>,
}

impl Report {
    /// Whether every mapping converged without a conflict, a refusal or an
    /// unjudgeable side.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self
            .converged
            .iter()
            .any(|entry| entry.outcome.is_failure())
    }
}

/// The mappings one run acts on, refusing before any of them is touched.
///
/// `pub(crate)` rather than private: [`crate::audit`]'s 1password target reuses
/// this exact selection, so that scoping a comparison and scoping a write cannot
/// answer "which mappings" differently.
pub(crate) fn selected<'a>(
    mirror: &'a Mirror,
    only: &[String],
) -> Result<Vec<&'a OnePasswordMapping>> {
    if only.is_empty() {
        return Ok(mirror.mappings.iter().collect());
    }
    let mut mappings = Vec::with_capacity(only.len());
    for id in only {
        let mapping = mirror.named(id).ok_or_else(|| Error::UnknownSyncMapping {
            mapping: id.clone(),
            option: "flake.safix.onepassword.mappings",
            declared: mirror.declared(),
        })?;
        mappings.push(mapping);
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::FieldName;
    use crate::progress::Silent;

    /// Every vector this transport produces, over an account, a vault, an item
    /// and the five operations.
    fn every_vector() -> Vec<Vec<String>> {
        let mut produced = Vec::new();
        for account in [None, Some("fixture.example.com")] {
            produced.push(whoami_arguments(account));
            produced.push(read_arguments(account, "fixture-vault", "grafana"));
            produced.push(create_arguments(account, "fixture-vault", "grafana"));
            produced.push(edit_arguments(account, "fixture-vault", "grafana"));
            produced.push(list_arguments(account, "fixture-vault"));
        }
        produced
    }

    /// The rule the stand-in enforces, held here as well so that a vector that
    /// grew an assignment is caught without a process.
    #[test]
    fn no_argument_vector_this_transport_builds_carries_an_assignment() {
        for arguments in every_vector() {
            for word in &arguments {
                assert!(
                    !word.contains('='),
                    "a vector carried the assignment '{word}': {arguments:?}"
                );
            }
        }
    }

    /// Every item command names the vault, which is service-account semantics:
    /// a command that omitted it would resolve against whatever vault the
    /// session happened to reach.
    #[test]
    fn every_item_command_names_its_vault() {
        for arguments in every_vector() {
            if !arguments.iter().any(|word| word == "item") {
                continue;
            }
            assert!(
                arguments.iter().any(|word| word == "--vault"),
                "an item command named no vault: {arguments:?}"
            );
        }
    }

    #[test]
    fn the_capability_is_all_four_fields_on_standard_input() {
        for field in FieldName::ALL {
            assert_eq!(
                CAPABILITIES.channel(field),
                Channel::Stdin,
                "{} is not on standard input",
                field.as_str()
            );
        }
        // Stated positively, so the value-shape refusal is not inherited by
        // analogy from a transport whose channel reads one line.
        assert!(CAPABILITIES.multiline);
    }

    #[test]
    fn an_address_splits_into_the_vault_and_the_title() {
        assert_eq!(
            address("fixture-vault/grafana"),
            ("fixture-vault", "grafana")
        );
        // An item title may carry the separator; a vault name may not, because
        // 1Password's own `op://` reference spelling already reserves it.
        assert_eq!(
            address("fixture-vault/alice/grafana"),
            ("fixture-vault", "alice/grafana")
        );
    }

    /// The item shape this transport reads, as the published reference prints
    /// it, including a member this version has never heard of.
    const ITEM: &str = r#"{
      "id": "abc123",
      "title": "grafana",
      "category": "LOGIN",
      "tags": ["work", "fleet"],
      "urls": [{ "label": "website", "primary": true, "href": "https://grafana.example.invalid" }],
      "fields": [
        { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "hunter2" },
        { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "alice@example.com" },
        { "id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": "minted by safix" },
        { "id": "safix-sync-state", "type": "CONCEALED", "label": "safix-sync-state", "value": "safix-sync-v1 deadbeef" },
        { "id": "one-time", "type": "OTP", "label": "one-time password", "value": "otpauth://totp/x" }
      ],
      "passkey": { "credentialId": "kept" },
      "sections": [{ "id": "custom", "label": "notes from a person" }]
    }"#;

    /// One member of a written payload, by JSON pointer.
    ///
    /// A pointer rather than `back["urls"][0]["href"]`, because indexing a
    /// `serde_json::Value` panics on a path that is not there and this
    /// workspace denies the construction that can. A missing pointer is the
    /// assertion's own failure: the payload did not carry the member.
    fn at(json: &serde_json::Value, pointer: &str) -> serde_json::Value {
        json.pointer(pointer)
            .expect("the payload carries the member the assertion names")
            .clone()
    }

    /// One field of a written payload, by its identifier, because a field's
    /// position in `fields[]` is not part of what the payload promises.
    fn field_by_id(json: &serde_json::Value, id: &str) -> serde_json::Value {
        at(json, "/fields")
            .as_array()
            .expect("the payload carries fields[] as an array")
            .iter()
            .find(|field| field.get("id").and_then(serde_json::Value::as_str) == Some(id))
            .expect("the payload carries the field the assertion names")
            .clone()
    }

    #[test]
    fn a_read_takes_the_value_the_four_fields_and_the_memory_out_of_one_object() {
        let item: Item = serde_json::from_str(ITEM).unwrap();
        let reading = Reading::of(item);

        let expect = |text: &str| Secret::read_from(&mut text.as_bytes()).unwrap();
        assert!(reading.record.value.unwrap().equals(&expect("hunter2")));
        assert!(
            reading
                .memory
                .unwrap()
                .equals(&expect("safix-sync-v1 deadbeef"))
        );

        let held = reading.record.fields;
        assert!(
            held.username
                .unwrap()
                .equals(&Field::Literal(String::from("alice@example.com")))
        );
        assert!(
            held.notes
                .unwrap()
                .equals(&Field::Literal(String::from("minted by safix")))
        );
        // The autofill website rather than a `url`-typed field, which is where
        // 1Password's documentation says a person's browser looks.
        assert!(held.url.unwrap().equals(&Field::Literal(String::from(
            "https://grafana.example.invalid"
        ))));
        assert_eq!(held.tags.len(), 2);
    }

    #[test]
    fn an_edit_writes_back_every_member_the_declaration_does_not_name() {
        let base: Item = serde_json::from_str(ITEM).unwrap();
        let value = Secret::read_from(&mut "rotated".as_bytes()).unwrap();
        let memory = Secret::read_from(&mut "safix-sync-v1 cafe".as_bytes()).unwrap();
        let fields = ResolvedFields {
            username: Some(Field::Literal(String::from("bob@example.com"))),
            ..ResolvedFields::default()
        };

        let mut written: Vec<u8> = Vec::new();
        Payload {
            title: "grafana",
            base: Some(&base),
            value: &value,
            fields: &fields,
            memory: Some(&memory),
        }
        .write_to(&mut written)
        .unwrap();

        let back: serde_json::Value = serde_json::from_slice(&written).unwrap();
        // The three members no declaration names, byte-identical.
        assert_eq!(at(&back, "/passkey/credentialId"), "kept");
        assert_eq!(at(&back, "/sections/0/label"), "notes from a person");
        assert_eq!(at(&back, "/id"), "abc123");

        let by_id = |id: &str| field_by_id(&back, id);
        assert_eq!(at(&by_id("password"), "/value"), "rotated");
        assert_eq!(at(&by_id("username"), "/value"), "bob@example.com");
        // Undeclared, so untouched rather than emptied.
        assert_eq!(at(&by_id("notesPlain"), "/value"), "minted by safix");
        assert_eq!(at(&by_id("one-time"), "/value"), "otpauth://totp/x");
        assert_eq!(at(&by_id("one-time"), "/type"), "OTP");
        assert_eq!(
            at(&by_id("safix-sync-state"), "/value"),
            "safix-sync-v1 cafe"
        );
        // Undeclared tags and url stay the item's own.
        assert_eq!(at(&back, "/tags/0"), "work");
        assert_eq!(at(&back, "/urls/0/href"), "https://grafana.example.invalid");
    }

    #[test]
    fn a_created_item_carries_the_value_the_declared_fields_and_nothing_else() {
        let value = Secret::read_from(&mut "first\nsecond\n".as_bytes()).unwrap();
        let fields = ResolvedFields {
            username: Some(Field::Literal(String::from("alice@example.com"))),
            url: Some(Field::Literal(String::from("https://x.example.invalid"))),
            notes: Some(Field::Literal(String::from("minted by safix"))),
            tags: vec![Field::Literal(String::from("safix"))],
        };
        let mut written: Vec<u8> = Vec::new();
        Payload {
            title: "grafana",
            base: None,
            value: &value,
            fields: &fields,
            memory: None,
        }
        .write_to(&mut written)
        .unwrap();

        let back: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(at(&back, "/title"), "grafana");
        assert_eq!(at(&back, "/category"), CATEGORY);
        assert_eq!(at(&back, "/tags/0"), "safix");
        assert_eq!(at(&back, "/urls/0/href"), "https://x.example.invalid");
        assert_eq!(at(&back, "/urls/0/primary"), true);
        let by_id = |id: &str| field_by_id(&back, id);
        // A multi-line value crosses whole: the channel is one JSON string on
        // standard input, so there is nothing to refuse about its shape.
        assert_eq!(at(&by_id("password"), "/value"), "first\nsecond\n");
        assert_eq!(at(&by_id("password"), "/purpose"), "PASSWORD");
        assert_eq!(at(&by_id("username"), "/value"), "alice@example.com");
        assert_eq!(at(&by_id("notesPlain"), "/purpose"), "NOTES");
        assert!(
            at(&back, "/fields")
                .as_array()
                .unwrap()
                .iter()
                .all(|field| field.get("id").and_then(serde_json::Value::as_str)
                    != Some(STATE_FIELD))
        );
    }

    /// The vault is judged before the item, which is what keeps two faults with
    /// two remedies from collapsing into one sentence.
    #[test]
    fn a_non_zero_exit_is_classified_by_the_programs_own_words() {
        let mirror: Mirror = serde_json::from_str(r#"{"account": null, "mappings": []}"#).unwrap();
        let quiet = Silent;
        let service = OnePassword::new(&mirror, &quiet);
        let arguments = read_arguments(None, "fixture-vault", "grafana");

        assert!(matches!(
            service.classify(
                "fixture-vault/grafana",
                "fixture-vault",
                &arguments,
                "[ERROR] \"fixture-vault\" isn't a vault in this account"
            ),
            Some(Error::OnePasswordVaultAbsent { .. })
        ));
        assert!(
            service
                .classify(
                    "fixture-vault/grafana",
                    "fixture-vault",
                    &arguments,
                    "[ERROR] \"grafana\" isn't an item in any vault"
                )
                .is_none()
        );
        assert!(matches!(
            service.classify(
                "fixture-vault/grafana",
                "fixture-vault",
                &arguments,
                "[ERROR] the service is unavailable"
            ),
            Some(Error::OnePasswordCommandFailed { .. })
        ));
    }
}
