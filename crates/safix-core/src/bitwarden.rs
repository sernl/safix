//! The operator's Bitwarden vault, and the whole of how `sync` reaches it.
//!
//! One transport: the vault's own client, driven as a child process, with the
//! master password read once per run and the session key it returns carried to
//! every later child. Every value travels standard input in and a pipe out;
//! what travels an argument vector is an item's own identifier, a folder's, and
//! the search term — never a value, never the master password, and never the
//! payload of a write.
//!
//! # What the client's own behaviour requires, measured rather than assumed
//!
//! Read out of `bitwarden-cli` 2026.8.0 on 2026-09-16, against a client whose
//! `BITWARDENCLI_APPDATA_DIR` was a scratch directory. This flake's pin is now
//! 2026.10.1, and the reading was not repeated against it:
//!
//! - `bw --nointeraction status` prints one JSON object,
//!   `{"serverUrl":…,"lastSync":…,"status":…}`, and `status` is
//!   `unauthenticated` for a client that was never logged in. The client also
//!   writes `Could not find dir, …; creating it instead.` lines around it, so
//!   [`Bitwarden::preflight`] reads the JSON from the first `{` of standard
//!   output rather than assuming the whole stream is the object.
//! - `--passwordfile <path>` is read by the client's own `NodeUtils.readFirstLine`,
//!   which is `fs.createReadStream(path)` behind `readline` — a stream read,
//!   never a `stat`. Measured twice: the bundled implementation at
//!   `lib/node_modules/@bitwarden/clients/build/bw.js`'s `readFirstLine`, and
//!   that same mechanism run against `/dev/stdin` with the password on a pipe,
//!   which returned the first line. So the transport passes `/dev/stdin` and
//!   writes the password there; the other fallback considered — a file in the
//!   run's own memory-backed staging root — is not taken, and `--passwordenv`
//!   is not the fallback under any outcome, because it would move the
//!   credential that outlives the run into an environment.
//!   The same measurement fixes one detail the design did not state: the client
//!   reads the *first line* only, so the password is written followed by a
//!   newline and a master password carrying one cannot be given at all — which
//!   is the client's own limit rather than safix's.
//! - `create item` and `edit item` read base64 JSON from standard input when no
//!   positional payload is given (`CliUtils.readStdin`, taken when
//!   `requestJson == null || requestJson === ""`). The documented positional
//!   `<encodedJson>` form is therefore never needed, and it is never used: a
//!   payload carrying a value in an argument vector is what this transport's
//!   own rule forbids. The base64 is computed here, not by a `bw encode`
//!   child, because the encoding is a pure function of bytes safix already
//!   holds and a second child is a second process the plaintext passes through.
//!
//! # `--nointeraction` on every invocation
//!
//! A client that would otherwise prompt fails instead of hanging a check.
//! safix asks for the master password itself, on a terminal, for the reason
//! [`crate::store`] asks for the database's: the child's standard input is
//! where safix writes, and a stream cannot be both a pipe and a keyboard.
//!
//! # The session key is in the child's environment and nowhere else
//!
//! The suite asserts, over every other transport, that no credential travels a
//! child's argument vector *or* its environment. This transport narrows that
//! claim deliberately, and the narrowing is exact: no master password and no
//! mapped value in any argument vector or any environment, on any invocation;
//! the session key in the environment of the invocations that need it, and in
//! no argument, no file safix writes, and no output path.
//!
//! The client offers no third channel — `BW_SESSION` in the environment or
//! `--session <key>` in argv, and nothing else. An argument vector is readable
//! by every process on the host through `/proc/*/cmdline`, where an environment
//! is readable by the same uid and root alone, so the key is placed in the
//! lesser exposure rather than in none, which this transport does not offer.
//! `tests::no_argument_vector_can_carry_a_value` is what holds that decision.
//!
//! # Every write is a read-modify-write
//!
//! `bw edit item` replaces the whole item. So a write fetches the item, sets
//! the value, the declared fields and — on a two-way mapping — the memory field
//! on that object, and sends the whole object back. A write that constructed a
//! fresh payload would delete every field of the item the declaration does not
//! govern, which is what `tests::an_edit_carries_the_rest_of_the_item_forward`
//! holds.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::endpoint::{
    Capabilities, Channel, Endpoint, Existing, Field, FieldName, Reading, Record, ResolvedFields,
};
use crate::enroll;
use crate::enroll::custody::DatabasePassword;
use crate::error::{Error, Result};
use crate::model::{Bitwarden as Declared, BitwardenMapping, BitwardenMode};
use crate::secret::Secret;
use crate::sync::{Outcome, Tally};

/// The environment variable naming the client, so a hermetic check can point
/// safix at a stub without a real `bw` on the host.
///
/// The shape [`crate::enroll::custody::KEEPASSXC_OVERRIDE`] has, read the same
/// way: one override mechanism per program, spelled the same everywhere.
pub const PROGRAM_OVERRIDE: &str = "SAFIX_BW";

/// The environment variable the client takes its session key in.
pub const SESSION_VARIABLE: &str = "BW_SESSION";

/// The custom field a two-way mapping records its last agreement in, on the
/// mapped item itself.
///
/// A field of the item rather than a companion item, which is the one place
/// this target's memory differs from `crate::store`'s: the client can write a
/// hidden custom field, which `keepassxc-cli` cannot, so this target needs no
/// reserved name suffix, no companion object, and no declaration can collide
/// with the memory.
pub const STATE_FIELD: &str = "safix-sync-state";

/// Bitwarden's own field type for a hidden custom field.
///
/// Hidden rather than text so that the memory is not shown beside the item's
/// own fields in a client, and so that it reads as bookkeeping rather than as
/// something a person should edit.
const HIDDEN: u8 = 1;

/// The path the master password is handed to the client as.
///
/// `/dev/stdin` and not a file safix writes: the module header records the
/// measurement that the client reads the path as a stream.
const PASSWORD_FILE: &str = "/dev/stdin";

/// What this transport can carry beside a value, and whether its value channel
/// takes more than one line.
///
/// The other half of `modules/flake/safix/fields.nix`'s `channels.bitwarden`,
/// which is what the nix half refuses a declaration against;
/// `modules/flake/checks/bitwarden.nix` holds that module's own table equal to
/// the shared one. `tags` is unsupported because this vault has no tag concept
/// at all — a folder is a placement and a collection is a permission boundary,
/// and neither is a label. `multiline` is true because the value crosses inside
/// a JSON payload on standard input rather than on a command line, so
/// [`Error::ValueSpansLines`] is a property of the keepassxc transport and not
/// one this target inherits.
pub const CAPABILITIES: Capabilities = Capabilities {
    username: Channel::Stdin,
    url: Channel::Stdin,
    notes: Channel::Stdin,
    tags: Channel::Unsupported,
    multiline: true,
};

/// Where the one master-password prompt comes from.
///
/// [`DatabasePassword`] rather than a trait of this target's own, and the
/// reuse is deliberate: that trait is "the password that unlocks the thing at
/// this address", its one implementation's prompt names the thing and
/// deliberately says nothing about which verb is asking
/// (`crates/safix/src/prompt.rs`'s own note on it), and the address this
/// target names is the server the client reports reaching. A second trait
/// would be a second prompt path to keep in step with the first, and a second
/// parameter on `audit`'s and `sync`'s own entry points for one object that
/// cannot be borrowed mutably twice.
type Prompt<'a> = dyn DatabasePassword + 'a;

/// What one declared mapping's address resolves against.
struct Claim {
    /// The mapping's own declared name, which is what the ambiguity refusal
    /// names.
    mapping: String,
    /// The declared folder, or none for the vault's root.
    folder: Option<String>,
    /// The item's declared name.
    item: String,
}

/// One client, unlocked for the length of one run.
///
/// No `Debug`: the session key is held here, and deriving one would print it
/// through the field.
pub struct Bitwarden {
    program: PathBuf,
    /// The declared server, or none for whichever one the client is configured
    /// against.
    server: Option<String>,
    /// The session key, once the run has unlocked or found an unlocked client.
    session: Option<Zeroizing<String>>,
    /// Whether this run is what unlocked the client, which is what decides
    /// whether it locks it again.
    unlocked_by_us: bool,
    /// Every declared address, with what it resolves against and which mapping
    /// declared it.
    claims: BTreeMap<String, Claim>,
    /// Every folder a declaration names, for [`Endpoint::list`].
    declared_folders: Vec<Option<String>>,
    /// The vault's folders, name to identifier, read once per run.
    folders: RefCell<Option<BTreeMap<String, String>>>,
    /// Each address's resolution, memoized for the run: the item's identifier,
    /// or none where the vault holds no such item.
    resolved: RefCell<BTreeMap<String, Option<String>>>,
    /// Server revisions seen by the decision, before another client can edit.
    revisions: RefCell<BTreeMap<String, String>>,
}

impl Bitwarden {
    /// A client for one declaration, before anything has been asked of it.
    #[must_use]
    pub fn new(declared: &Declared) -> Self {
        let mut claims = BTreeMap::new();
        let mut declared_folders: Vec<Option<String>> = Vec::new();
        for mapping in &declared.mappings {
            claims.insert(
                declared.address_of(mapping),
                Claim {
                    mapping: mapping.id.clone(),
                    folder: mapping.bitwarden.folder.clone(),
                    item: mapping.bitwarden.item.clone(),
                },
            );
            let folder = mapping.bitwarden.folder.clone();
            if !declared_folders.contains(&folder) {
                declared_folders.push(folder);
            }
        }
        Self {
            program: program(),
            server: declared.server.clone(),
            session: None,
            unlocked_by_us: false,
            claims,
            declared_folders,
            folders: RefCell::new(None),
            resolved: RefCell::new(BTreeMap::new()),
            revisions: RefCell::new(BTreeMap::new()),
        }
    }

    /// The server a report names: the declared one, or what the client
    /// reported reaching once it was asked.
    #[must_use]
    pub fn server(&self) -> String {
        self.server.clone().unwrap_or_default()
    }

    /// Ask the client about itself, unlock it where a terminal allows, and
    /// refresh its local copy — in that order, once per run, before any
    /// mapping is read.
    ///
    /// # Errors
    ///
    /// [`Error::BitwardenUnavailable`] when the client cannot be run,
    /// [`Error::BitwardenLocked`] for a client that is not logged in or is
    /// locked with no terminal to ask on, [`Error::BitwardenServerMismatch`]
    /// when a declared server is not the one reached,
    /// [`Error::BitwardenCommandFailed`] when the client refuses an
    /// invocation, and [`Error::BitwardenStale`] when its refresh fails.
    pub fn preflight(&mut self, password: &mut Prompt<'_>) -> Result<()> {
        let printed = self.invoke(&status_arguments(), None)?;
        let status = object_of(&printed)?;
        let state = text_at(&status, "status").unwrap_or_default();
        let reached = text_at(&status, "serverUrl").unwrap_or_default();

        if state == "unauthenticated" {
            return Err(Error::BitwardenLocked {
                state: "unauthenticated",
            });
        }
        // Before the unlock rather than after it: a run that prompted for a
        // master password and then refused over the server would have asked a
        // person for a credential it had already decided not to use.
        if let Some(declared) = self.server.clone()
            && !same_server(&declared, &reached)
        {
            return Err(Error::BitwardenServerMismatch { declared, reached });
        }

        if state == "locked" {
            if !enroll::terminal_present() {
                return Err(Error::BitwardenLocked { state: "locked" });
            }
            let named = if reached.is_empty() {
                String::from("the vault")
            } else {
                reached.clone()
            };
            let master = password.database_password(std::path::Path::new(&named))?;
            self.unlock(&master)?;
            self.unlocked_by_us = true;
        }

        // One refresh for the whole run, and a failed one refuses every
        // mapping: the client's reads answer from a local copy that may predate
        // another device's change, so a comparison against a stale copy would
        // report agreement that is not there.
        self.invoke(&sync_arguments(), None)
            .map_err(|reason| Error::BitwardenStale {
                output: reason.to_string(),
            })?;
        Ok(())
    }

    /// Lock the client again, when and only when this run is what unlocked it.
    ///
    /// A run that found the client already unlocked leaves it as it found it:
    /// the session was the operator's before safix ran, and invalidating it
    /// would end whatever else they were doing with it.
    ///
    /// Nothing is raised. The run's own outcome is what the caller reports, and
    /// a client that will not lock has already done everything the run asked of
    /// it.
    pub fn lock(&mut self) {
        if !self.unlocked_by_us {
            return;
        }
        drop(self.invoke(&lock_arguments(), None));
        self.session = None;
        self.unlocked_by_us = false;
    }

    /// The identifier of the item one declared address names, or none where
    /// the vault holds no such item.
    ///
    /// Memoized for the run: the same address is resolved by the read and then
    /// by the write, and two answers would be two items.
    ///
    /// # Errors
    ///
    /// [`Error::BitwardenItemAmbiguous`] when more than one item answers to
    /// the address, and whatever the client refused the search with.
    pub fn resolve(&self, address: &str) -> Result<Option<String>> {
        if let Some(known) = self.resolved.borrow().get(address) {
            return Ok(known.clone());
        }
        Ok(self.search(address)?.map(|(id, _)| id))
    }

    fn search(&self, address: &str) -> Result<Option<(String, Value)>> {
        let Some(claim) = self.claims.get(address) else {
            // An address no declaration carries is one the caller invented,
            // which is a defect here rather than a state of the vault.
            return Err(Error::BitwardenCommandFailed {
                address: address.to_owned(),
                arguments: String::from("<resolve>"),
                output: String::from("no declared mapping names this address"),
            });
        };
        let folder = self.folder_id(claim.folder.as_deref())?;
        let printed = self.invoke(&search_arguments(&claim.item), None)?;
        let mut matched = array_of(&printed)?
            .into_iter()
            .filter(|item| item.get("name").and_then(Value::as_str) == Some(claim.item.as_str()))
            .filter(|item| text_at_value(item, "folderId") == folder)
            .collect::<Vec<_>>();

        // Nothing picks between two items with one name: a vault legitimately
        // holds both, and a mirror that chose would converge a person's secret
        // with whichever one happened to sort first.
        if matched.len() > 1 {
            return Err(Error::BitwardenItemAmbiguous {
                mapping: claim.mapping.clone(),
                address: address.to_owned(),
                matched: matched.len(),
            });
        }
        let Some(item) = matched.pop() else {
            self.resolved.borrow_mut().insert(address.to_owned(), None);
            return Ok(None);
        };
        let identifier = text_at_value(&item, "id")
            .ok_or_else(|| self.failed(address, "The listed item has no identifier.".into()))?;
        self.resolved
            .borrow_mut()
            .insert(address.to_owned(), Some(identifier.clone()));
        Ok(Some((identifier, item)))
    }

    /// Which mapping declared one address, for a refusal that names it.
    #[must_use]
    pub fn mapping_of(&self, address: &str) -> Option<&str> {
        self.claims.get(address).map(|claim| claim.mapping.as_str())
    }

    /// Write one item: the value, the declared fields, and the agreement when
    /// the mode records one — all in one invocation.
    ///
    /// One write rather than two, which is what makes the ordering
    /// `crate::sync::remembered_after` insists on unnecessary here: the memory
    /// and the value it is about land together, so there is no window in which
    /// the memory describes a value that was not written.
    ///
    /// # Errors
    ///
    /// [`Error::BitwardenItemAmbiguous`] from the address's own resolution,
    /// and whatever the client refused the write with.
    pub fn write_item(
        &self,
        address: &str,
        value: &Secret,
        fields: &ResolvedFields,
        memory: Option<&str>,
        existing: Existing,
    ) -> Result<()> {
        if value.is_empty() {
            return Err(Error::EmptyValue);
        }
        let identifier = self.resolve(address)?;
        let claim = self.claims.get(address);
        let folder = match claim {
            Some(claim) => self.folder_id(claim.folder.as_deref())?,
            None => None,
        };
        let name = claim.map_or(address, |claim| claim.item.as_str());

        let base = match (existing, identifier.as_deref()) {
            (Existing::Present, Some(identifier)) => {
                let expected = self.revisions.borrow_mut().remove(identifier);
                if expected.is_some() {
                    self.invoke(&sync_arguments(), None)?;
                }
                let current = self.read_item(identifier)?;
                if expected.is_some() && text_at_value(&current, "revisionDate") != expected {
                    return Err(self.failed(address, "The item changed after it was read. Run safix audit bitwarden before retrying.".into()));
                }
                Some(current)
            }
            _ => None,
        };
        let payload = payload_of(
            base.as_ref(),
            name,
            folder.as_deref(),
            value,
            fields,
            memory,
        )?;
        let encoded = Zeroizing::new(crate::base64::encode(&payload));

        match identifier.as_deref() {
            Some(identifier) => self.invoke(&edit_arguments(identifier), Some(encoded.as_bytes())),
            None => self.invoke(&create_arguments(), Some(encoded.as_bytes())),
        }?;
        // The item's identifier is new after a create, and stale after an edit
        // that moved it, so the memo is dropped rather than guessed at.
        self.resolved.borrow_mut().remove(address);
        if let Some((_, held)) = self.search(address)?
            && value_of(&held).is_some_and(|actual| actual.as_bytes() == value.expose())
            && fields.diff(&held_fields(&held, fields)?).is_empty()
            && memory.is_none_or(|expected| {
                custom_field(&held, STATE_FIELD).as_deref() == Some(expected)
            })
        {
            return Ok(());
        }
        Err(self.failed(
            address,
            "Read-back did not confirm the write. Run safix audit bitwarden before retrying."
                .into(),
        ))
    }

    /// One item, as the client prints it.
    ///
    /// # Errors
    ///
    /// Whatever the client refused the read with, and
    /// [`Error::BitwardenCommandFailed`] when what it printed is not an
    /// object.
    pub fn read_item(&self, identifier: &str) -> Result<Value> {
        let printed = self.invoke(&get_arguments(identifier), None)?;
        Ok(Value::Object(object_of(&printed)?))
    }

    /// The vault's folders, name to identifier, read once per run.
    fn folder_id(&self, folder: Option<&str>) -> Result<Option<String>> {
        let Some(folder) = folder else {
            // The vault's root, which the client reports as a folder whose
            // identifier is null — so an item there carries no folder rather
            // than one named for the root.
            return Ok(None);
        };
        if self.folders.borrow().is_none() {
            let printed = self.invoke(&folders_arguments(), None)?;
            let listed = array_of(&printed)?;
            let mut known = BTreeMap::new();
            for entry in &listed {
                if let (Some(name), Some(identifier)) =
                    (text_at_value(entry, "name"), text_at_value(entry, "id"))
                {
                    known.insert(name, identifier);
                }
            }
            *self.folders.borrow_mut() = Some(known);
        }
        Ok(self
            .folders
            .borrow()
            .as_ref()
            .and_then(|known| known.get(folder).cloned()))
    }

    /// One invocation, with `--nointeraction` first, the session key in the
    /// child's environment when there is one, and the payload — never a
    /// positional — on standard input.
    ///
    /// # Errors
    ///
    /// [`Error::BitwardenUnavailable`] when the client cannot be run, and
    /// [`Error::BitwardenCommandFailed`] with a safe diagnostic when it exits non-zero.
    fn invoke(&self, arguments: &[String], stdin: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut command = Command::new(&self.program);
        command.arg("--nointeraction");
        command.args(arguments);
        for (name, value) in session_environment(self.session.as_ref().map(|key| key.as_str())) {
            command.env(name, value);
        }
        command
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .map_err(|cause| Error::BitwardenUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        if let Some(payload) = stdin {
            let mut pipe = child.stdin.take().ok_or(Error::StorePipeMissing)?;
            pipe.write_all(payload)
                .and_then(|()| pipe.flush())
                .map_err(|cause| Error::SecretRead { cause })?;
        }
        let finished = child
            .wait_with_output()
            .map_err(|cause| Error::BitwardenUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        if !finished.status.success() {
            return Err(Error::BitwardenCommandFailed {
                address: address_in(arguments),
                arguments: arguments.join(" "),
                output: diagnostic(&finished.stderr),
            });
        }
        Ok(finished.stdout)
    }

    /// The unlock, with the master password on the child's standard input and
    /// the session key read off its standard output.
    fn unlock(&mut self, master: &Secret) -> Result<()> {
        let mut child = Command::new(&self.program)
            .arg("--nointeraction")
            .args(unlock_arguments())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|cause| Error::BitwardenUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        {
            let mut pipe = child.stdin.take().ok_or(Error::StorePipeMissing)?;
            // The newline is what ends the line the client reads, and the
            // module header records the measurement that it reads exactly one.
            master
                .write_to(&mut pipe)
                .and_then(|()| pipe.write_all(b"\n"))
                .and_then(|()| pipe.flush())
                .map_err(|cause| Error::SecretRead { cause })?;
        }
        let finished = child
            .wait_with_output()
            .map_err(|cause| Error::BitwardenUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        if !finished.status.success() {
            return Err(Error::BitwardenCommandFailed {
                address: String::from("<the vault>"),
                arguments: unlock_arguments().join(" "),
                output: diagnostic(&finished.stderr),
            });
        }
        let output = Zeroizing::new(finished.stdout);
        let printed = std::str::from_utf8(&output).map_err(|_| Error::BitwardenCommandFailed {
            address: "<the vault>".into(),
            arguments: unlock_arguments().join(" "),
            output: "unlock returned a session token that is not UTF-8".into(),
        })?;
        self.session = Some(Zeroizing::new(printed.trim().to_owned()));
        Ok(())
    }
}

/// This transport's unlock is [`Bitwarden::preflight`], which takes the one
/// thing a trait method cannot be handed — the prompt the master password is
/// asked on — and additionally performs the refresh and the two refusals that
/// have to precede the first read of a run.
impl Endpoint for Bitwarden {
    fn target(&self) -> &'static str {
        "bitwarden"
    }

    /// The value at this address, the fields beside it, and the memory the
    /// item's hidden field holds.
    ///
    /// One invocation for all three, where the keepassxc transport needs two:
    /// the client prints the whole item as JSON, so they arrive together and
    /// there is no second pipe for any of them to travel.
    fn read(&self, id: &str, declared: &ResolvedFields) -> Result<Option<Reading>> {
        let known = self.resolved.borrow().get(id).cloned();
        let (identifier, item) = match known {
            Some(Some(identifier)) => {
                let item = self.read_item(&identifier)?;
                (identifier, item)
            }
            Some(None) => return Ok(None),
            None => match self.search(id)? {
                Some(found) => found,
                None => return Ok(None),
            },
        };
        if let Some(revision) = text_at_value(&item, "revisionDate") {
            self.revisions
                .borrow_mut()
                .entry(identifier)
                .or_insert(revision);
        }
        let value = match value_of(&item) {
            Some(value) => Some(Secret::read_from(&mut value.as_bytes())?),
            None => None,
        };
        // An unreadable memory is no memory, as everywhere: it is safix's own
        // bookkeeping.
        let memory = custom_field(&item, STATE_FIELD)
            .and_then(|line| Secret::read_from(&mut line.as_bytes()).ok());
        Ok(Some(Reading {
            record: Record {
                value,
                fields: held_fields(&item, declared)?,
            },
            memory,
        }))
    }

    /// The value, its declared fields and the memory, in one write.
    fn write(
        &mut self,
        id: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = record.value.as_ref() else {
            return Err(Error::NoValueRead);
        };
        let line = memory.map(line_of).transpose()?;
        self.write_item(id, value, &record.fields, line.as_deref(), existing)
    }

    /// The memory, beside the value the vault already holds, in the one write
    /// this transport makes: the item is read, the memory set on it, and the
    /// whole item sent back.
    fn remember(&mut self, id: &str, memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        let Some(held) = Endpoint::read(self, id, &ResolvedFields::default())? else {
            return Ok(());
        };
        let Some(carried) = held.record.value else {
            return Ok(());
        };
        let line = line_of(memory)?;
        self.write_item(
            id,
            &carried,
            &ResolvedFields::default(),
            Some(&line),
            Existing::Present,
        )
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        match existing {
            Existing::Absent => Error::BitwardenItemAbsent {
                mapping: mapping.to_owned(),
                address: address.to_owned(),
                mode,
            },
            Existing::Present => Error::BitwardenItemEmpty {
                mapping: mapping.to_owned(),
                address: address.to_owned(),
                mode,
            },
        }
    }

    /// An ambiguous address is a refusal of the mapping rather than an
    /// unjudgeable side: nothing about the vault is unknown, and what the
    /// operator has to do is rename one of two items.
    fn refuses(&self, error: &Error) -> bool {
        matches!(error, Error::BitwardenItemAmbiguous { .. })
    }

    fn failed(&self, address: &str, output: String) -> Error {
        Error::BitwardenCommandFailed {
            address: address.to_owned(),
            arguments: String::from("<the safix write path>"),
            output,
        }
    }

    /// Every item under the folders the declarations name.
    ///
    /// The addresses, in the shape a report names them, so that a lingering
    /// item reads the same way a declared one does.
    fn list(&self) -> Result<Vec<String>> {
        let mut held = Vec::new();
        for folder in &self.declared_folders {
            let wanted = self.folder_id(folder.as_deref())?;
            let printed = self.invoke(&list_arguments(), None)?;
            for item in array_of(&printed)? {
                if text_at_value(&item, "folderId") != wanted {
                    continue;
                }
                let Some(name) = text_at_value(&item, "name") else {
                    continue;
                };
                let address = match folder {
                    Some(folder) => format!("{folder}/{name}"),
                    None => name,
                };
                if !held.contains(&address) {
                    held.push(address);
                }
            }
        }
        held.sort();
        Ok(held)
    }

    fn capabilities(&self) -> Capabilities {
        CAPABILITIES
    }
}

/// The memory line, as the payload's hidden field carries it.
///
/// The memory is a format tag and a digest rather than a value, which is why it
/// may become a string at all; it still lands nowhere but the item it is about.
fn line_of(memory: &Secret) -> Result<String> {
    let mut bytes = Zeroizing::new(Vec::new());
    memory
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|_| Error::NoValueRead)
}
fn diagnostic(stderr: &[u8]) -> String {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if lower.contains("unknown option") || lower.contains("unknown command") {
        return "Unsupported Bitwarden CLI. Check bw --version and update bw.".into();
    }
    if lower.contains("locked") || lower.contains("session") {
        return "The session expired or the vault is locked. Check bw status and run bw unlock."
            .into();
    }
    "Check bw status, bw sync and item permissions.".into()
}

/// The client [`PROGRAM_OVERRIDE`] names, or `bw`.
///
/// The shape `crate::enroll::custody`'s own `named` has, read the same way and
/// with the same empty-value rule: an override set to nothing is no override.
#[must_use]
pub fn program() -> PathBuf {
    std::env::var_os(PROGRAM_OVERRIDE)
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("bw"), PathBuf::from)
}

/// The environment one invocation carries, which is the session key and
/// nothing else.
///
/// A function rather than a line inside [`Bitwarden::invoke`] so that the one
/// place the key may travel is a thing a test can enumerate; the session key
/// in the child's environment and nowhere else is asserted over this.
#[must_use]
pub fn session_environment(session: Option<&str>) -> Vec<(&'static str, String)> {
    match session {
        Some(key) => vec![(SESSION_VARIABLE, key.to_owned())],
        None => Vec::new(),
    }
}

/// The argument vector the client's own state is read through.
#[must_use]
pub fn status_arguments() -> Vec<String> {
    vec![String::from("status")]
}

/// The argument vector the unlock is performed through.
///
/// `--passwordfile /dev/stdin` and never `--passwordenv`: the master password
/// is the credential that outlives the run, and an environment is not where it
/// goes. The module header records the measurement that the client reads the
/// path as a stream.
#[must_use]
pub fn unlock_arguments() -> Vec<String> {
    vec![
        String::from("--raw"),
        String::from("unlock"),
        String::from("--passwordfile"),
        String::from(PASSWORD_FILE),
    ]
}

/// The argument vector the client's local copy is refreshed through.
#[must_use]
pub fn sync_arguments() -> Vec<String> {
    vec![String::from("sync")]
}

/// The argument vector the client is locked through.
#[must_use]
pub fn lock_arguments() -> Vec<String> {
    vec![String::from("lock")]
}

/// The argument vector the vault's folders are listed through.
#[must_use]
pub fn folders_arguments() -> Vec<String> {
    vec![String::from("list"), String::from("folders")]
}

/// The argument vector every item is listed through, for the lingering report.
#[must_use]
pub fn list_arguments() -> Vec<String> {
    vec![String::from("list"), String::from("items")]
}

/// The argument vector one declared item name is searched for through.
///
/// The name is a declared string out of a world-readable store, never a value:
/// what a declaration writes may travel an argument vector, and what an
/// encrypted entry holds may not.
#[must_use]
pub fn search_arguments(item: &str) -> Vec<String> {
    vec![
        String::from("list"),
        String::from("items"),
        String::from("--search"),
        item.to_owned(),
    ]
}

/// The argument vector one item is read through.
#[must_use]
pub fn get_arguments(identifier: &str) -> Vec<String> {
    vec![
        String::from("get"),
        String::from("item"),
        identifier.to_owned(),
    ]
}

/// The argument vector one item is created through.
///
/// No positional payload: the documented `<encodedJson>` form would put the
/// value in an argument vector, and the client reads the payload from standard
/// input when the positional is absent — which the module header records as
/// measured.
#[must_use]
pub fn create_arguments() -> Vec<String> {
    vec![String::from("create"), String::from("item")]
}

/// The argument vector one item is edited through, for [`create_arguments`]'s
/// reason.
#[must_use]
pub fn edit_arguments(identifier: &str) -> Vec<String> {
    vec![
        String::from("edit"),
        String::from("item"),
        identifier.to_owned(),
    ]
}

/// Whether a declared server and a reached one are the same server.
///
/// Compared without a trailing slash, because `https://vault.example.org` and
/// `https://vault.example.org/` are one server and refusing over the byte would
/// be a refusal about punctuation.
fn same_server(declared: &str, reached: &str) -> bool {
    declared.trim_end_matches('/') == reached.trim_end_matches('/')
}

/// The item identifier an argument vector names, for a refusal that says what
/// it refused over.
fn address_in(arguments: &[String]) -> String {
    arguments
        .last()
        .filter(|_| arguments.len() > 2)
        .cloned()
        .unwrap_or_else(|| String::from("<the vault>"))
}

/// The JSON object a client's answer carries, read from its first `{`.
///
/// From the first brace rather than from byte zero, because the client writes
/// its own `Could not find dir, …` notices around the answer — measured, and
/// recorded in the module header.
fn object_of(printed: &[u8]) -> Result<Map<String, Value>> {
    let at = printed.iter().position(|byte| *byte == b'{').unwrap_or(0);
    let body = printed.get(at..).unwrap_or_default();
    serde_json::from_slice::<Map<String, Value>>(body).map_err(|cause| {
        Error::BitwardenCommandFailed {
            address: String::from("<the vault>"),
            arguments: String::from("<a json answer>"),
            output: cause.to_string(),
        }
    })
}

/// The JSON array a client's answer carries, read from its first `[`.
fn array_of(printed: &[u8]) -> Result<Vec<Value>> {
    let at = printed.iter().position(|byte| *byte == b'[').unwrap_or(0);
    let body = printed.get(at..).unwrap_or_default();
    serde_json::from_slice::<Vec<Value>>(body).map_err(|cause| Error::BitwardenCommandFailed {
        address: String::from("<the vault>"),
        arguments: String::from("<a json answer>"),
        output: cause.to_string(),
    })
}

/// One string member of an object, or none where it is absent or null.
fn text_at(object: &Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|text| !text.is_empty())
}

/// One string member of a value that may not be an object at all.
fn text_at_value(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|text| !text.is_empty())
}

/// The value an item carries, as the client prints it: `login.password`.
fn value_of(item: &Value) -> Option<String> {
    item.get("login")
        .and_then(|login| login.get("password"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// One named custom field of an item, or none where it carries no such field.
fn custom_field(item: &Value, name: &str) -> Option<String> {
    item.get("fields")?
        .as_array()?
        .iter()
        .find(|field| text_at_value(field, "name").as_deref() == Some(name))
        .and_then(|field| text_at_value(field, "value"))
}

/// The fields an item carries, read for the declared ones alone.
///
/// A declaration that names no field reads nothing, which is
/// [`ResolvedFields::wanted`]'s own contract: safix declares nothing about a
/// field the mapping does not name, and an item's own username is the
/// operator's until a declaration takes it.
///
/// Read as [`Field::Resolved`] whatever the declaration's own shape, because
/// what the vault holds is a value out of the vault; [`Field::equals`] is what
/// compares it against a declared literal.
fn held_fields(item: &Value, declared: &ResolvedFields) -> Result<ResolvedFields> {
    let mut held = ResolvedFields::default();
    for field in declared.wanted() {
        let carried = match field {
            FieldName::Username => item
                .get("login")
                .and_then(|login| login.get("username"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            FieldName::Url => item
                .get("login")
                .and_then(|login| login.get("uris"))
                .and_then(Value::as_array)
                .and_then(|uris| uris.first())
                .and_then(|uri| text_at_value(uri, "uri")),
            FieldName::Notes => item
                .get("notes")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .filter(|notes| !notes.is_empty()),
            // Never carried, so never read: a declared tag is refused at
            // evaluation and cannot reach here.
            FieldName::Tags => None,
        };
        let Some(carried) = carried else {
            continue;
        };
        let carried = Field::Resolved(Secret::read_from(&mut carried.as_bytes())?);
        match field {
            FieldName::Username => held.username = Some(carried),
            FieldName::Url => held.url = Some(carried),
            FieldName::Notes => held.notes = Some(carried),
            FieldName::Tags => held.tags.push(carried),
        }
    }
    Ok(held)
}

/// One JSON member of a payload, with a secret leaf that has no other egress.
///
/// The reason this exists rather than a [`Value`] tree: a value may not be put
/// in a `Value::String`, because that is a plaintext `String` with no zeroizing
/// owner, reachable for as long as the tree is. Each leaf that carries a secret
/// stays a [`Secret`] until the serializer writes it, and the whole serialized
/// payload is held in a zeroizing buffer by the one caller.
enum Piece<'a> {
    /// A member of the fetched item the declaration does not govern, carried
    /// forward exactly as the client printed it.
    Kept(&'a Value),
    /// A secret leaf: the value, or a field resolved out of another entry.
    Secret(&'a Secret),
    /// A string safix wrote, which came out of a declaration and is therefore
    /// not a secret.
    Text(String),
    /// Bitwarden's own field type, which is a number.
    Number(u8),
    /// An object safix assembles.
    Object(Vec<(String, Piece<'a>)>),
    /// An array safix assembles.
    Array(Vec<Piece<'a>>),
    /// A member that is explicitly nothing, which is not the same as one that
    /// is absent.
    Null,
}

impl serde::Serialize for Piece<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Kept(value) => value.serialize(serializer),
            Self::Secret(secret) => {
                let mut exposed = Zeroizing::new(Vec::new());
                secret
                    .write_to(&mut *exposed)
                    .map_err(serde::ser::Error::custom)?;
                let text = std::str::from_utf8(&exposed)
                    .map_err(|_| serde::ser::Error::custom("destination requires UTF-8 text"))?;
                serializer.serialize_str(text)
            }
            Self::Text(text) => serializer.serialize_str(text),
            Self::Number(number) => serializer.serialize_u8(*number),
            Self::Object(members) => {
                use serde::ser::SerializeMap as _;
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (key, value) in members {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
            Self::Array(items) => {
                use serde::ser::SerializeSeq as _;
                let mut sequence = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    sequence.serialize_element(item)?;
                }
                sequence.end()
            }
            Self::Null => serializer.serialize_none(),
        }
    }
}

/// The payload one write sends: the fetched item with the value, the declared
/// fields and the memory set on it, or a fresh login item where the vault holds
/// none.
///
/// Read-modify-write rather than a fresh payload for an existing item, because
/// `bw edit item` replaces the whole item: every member the declaration does
/// not govern is carried forward from what the client printed, which is what
/// keeps a `totp`, a second URI or somebody's own custom field from being
/// deleted by a value repair.
fn payload_of(
    base: Option<&Value>,
    name: &str,
    folder: Option<&str>,
    value: &Secret,
    fields: &ResolvedFields,
    memory: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let empty = Map::new();
    let held = base.and_then(Value::as_object).unwrap_or(&empty);

    let mut members: Vec<(String, Piece<'_>)> = Vec::new();
    for (key, carried) in held {
        // The three members below are assembled rather than kept, because the
        // declaration governs them.
        if matches!(key.as_str(), "login" | "notes" | "fields") {
            continue;
        }
        members.push((key.clone(), Piece::Kept(carried)));
    }
    if !held.contains_key("object") {
        members.push((String::from("object"), Piece::Text(String::from("item"))));
    }
    if !held.contains_key("type") {
        // Bitwarden's own type 1, a login item, which is the one shape that
        // carries a password at all.
        members.push((String::from("type"), Piece::Number(1)));
    }
    if !held.contains_key("name") {
        members.push((String::from("name"), Piece::Text(name.to_owned())));
    }
    if !held.contains_key("folderId") {
        members.push((
            String::from("folderId"),
            match folder {
                Some(folder) => Piece::Text(folder.to_owned()),
                None => Piece::Null,
            },
        ));
    }

    members.push((String::from("login"), login_of(held, value, fields)));
    members.push((String::from("notes"), notes_of(held, fields)));
    members.push((String::from("fields"), custom_fields_of(held, memory)));

    let serialized = serde_json::to_vec(&Piece::Object(members)).map_err(|cause| {
        Error::BitwardenCommandFailed {
            address: name.to_owned(),
            arguments: String::from("<the item payload>"),
            output: cause.to_string(),
        }
    })?;
    Ok(Zeroizing::new(serialized))
}

/// The item's `login`, with the value as its password and the declared
/// username and url beside it.
///
/// Every other member of an existing `login` — a `totp`, a second URI past the
/// first — is carried forward: the declaration governs three fields and says
/// nothing about the rest of the item.
fn login_of<'a>(
    held: &'a Map<String, Value>,
    value: &'a Secret,
    fields: &'a ResolvedFields,
) -> Piece<'a> {
    let login = held.get("login").and_then(Value::as_object);

    let mut members: Vec<(String, Piece<'a>)> = Vec::new();
    for (key, carried) in login.into_iter().flatten() {
        if matches!(key.as_str(), "password" | "username" | "uris") {
            continue;
        }
        members.push((key.clone(), Piece::Kept(carried)));
    }
    members.push((String::from("password"), Piece::Secret(value)));
    members.push((
        String::from("username"),
        match fields.username.as_ref() {
            Some(username) => piece_of(username),
            None => login
                .and_then(|login| login.get("username"))
                .map_or(Piece::Null, Piece::Kept),
        },
    ));
    members.push((String::from("uris"), uris_of(login, fields)));
    Piece::Object(members)
}

/// The item's `login.uris`, with the declared url as the first entry.
///
/// A declared url replaces the first URI and leaves every later one where it
/// was, because the declaration names one address and says nothing about the
/// others the person put there.
fn uris_of<'a>(login: Option<&'a Map<String, Value>>, fields: &'a ResolvedFields) -> Piece<'a> {
    let held: Vec<&Value> = login
        .and_then(|login| login.get("uris"))
        .and_then(Value::as_array)
        .map(|uris| uris.iter().collect())
        .unwrap_or_default();

    let Some(url) = fields.url.as_ref() else {
        return Piece::Array(held.into_iter().map(Piece::Kept).collect());
    };
    let mut items = vec![Piece::Object(vec![
        (String::from("match"), Piece::Null),
        (String::from("uri"), piece_of(url)),
    ])];
    items.extend(held.into_iter().skip(1).map(Piece::Kept));
    Piece::Array(items)
}

/// The item's `notes`, which the declaration governs when it names them.
fn notes_of<'a>(held: &'a Map<String, Value>, fields: &'a ResolvedFields) -> Piece<'a> {
    match fields.notes.as_ref() {
        Some(notes) => piece_of(notes),
        None => held.get("notes").map_or(Piece::Null, Piece::Kept),
    }
}

/// The item's custom fields, with the memory among them when the mode records
/// one.
///
/// Every custom field the person put there is carried forward, and the
/// memory's own entry is replaced rather than appended, so that a two-way
/// mapping converged twice leaves one memory rather than two.
fn custom_fields_of<'a>(held: &'a Map<String, Value>, memory: Option<&str>) -> Piece<'a> {
    let carried: Vec<&Value> = held
        .get("fields")
        .and_then(Value::as_array)
        .map(|fields| fields.iter().collect())
        .unwrap_or_default();

    let mut items: Vec<Piece<'a>> = Vec::new();
    for field in carried {
        if text_at_value(field, "name").as_deref() == Some(STATE_FIELD) {
            continue;
        }
        items.push(Piece::Kept(field));
    }
    if let Some(line) = memory {
        items.push(Piece::Object(vec![
            (String::from("name"), Piece::Text(String::from(STATE_FIELD))),
            (String::from("value"), Piece::Text(line.to_owned())),
            (String::from("type"), Piece::Number(HIDDEN)),
        ]));
    }
    Piece::Array(items)
}

/// One resolved field as the payload carries it: a literal stays a string, and
/// a value read out of another entry stays a secret until it is written.
fn piece_of(field: &Field) -> Piece<'_> {
    match field {
        Field::Literal(text) => Piece::Text(text.clone()),
        Field::Resolved(secret) => Piece::Secret(secret),
    }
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
    pub mode: BitwardenMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The vault endpoint, as the address the declaration names.
    pub address: String,
    /// What happened.
    pub outcome: Outcome,
}

/// Everything a run judged, and what it found beside it.
pub struct Report {
    /// The server the run converged against, as the declaration names it or as
    /// the empty string where none was declared.
    pub server: String,
    /// One entry per declared mapping, in declaration order. Every declared
    /// mapping is here, whatever happened to it.
    pub converged: Vec<Converged>,
    /// Items under a declared folder that no declared mapping names.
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

    /// How many mappings ended in each outcome.
    #[must_use]
    pub fn tally(&self) -> Tally {
        let count = |wanted: &str| {
            self.converged
                .iter()
                .filter(|entry| entry.outcome.as_str() == wanted)
                .count()
        };
        Tally {
            unchanged: count("unchanged"),
            updated: count("updated"),
            pulled: count("pulled"),
            fields_updated: count("fields updated"),
            fields_diverged: count("fields diverged"),
            conflict: count("conflict"),
            refused: count("refused"),
            not_judged: count("not judged"),
        }
    }
}

/// The mappings one run acts on, refusing before any of them is touched.
///
/// `pub(crate)` rather than private: [`crate::audit`]'s bitwarden target
/// reuses this exact selection, so that scoping a comparison and scoping a
/// write cannot answer "which mappings" differently.
pub(crate) fn selected<'a>(
    declared: &'a Declared,
    only: &[String],
) -> Result<Vec<&'a BitwardenMapping>> {
    if only.is_empty() {
        return Ok(declared.mappings.iter().collect());
    }
    let mut mappings = Vec::with_capacity(only.len());
    for id in only {
        let mapping = declared
            .named(id)
            .ok_or_else(|| Error::UnknownSyncMapping {
                mapping: id.clone(),
                option: "flake.safix.bitwarden.mappings",
                declared: declared.declared(),
            })?;
        mappings.push(mapping);
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).expect("a fixture value reads")
    }

    fn declared_fields() -> ResolvedFields {
        ResolvedFields {
            username: Some(Field::Literal(String::from("alice@example.com"))),
            url: Some(Field::Literal(String::from(
                "https://grafana.example.invalid",
            ))),
            notes: Some(Field::Literal(String::from("minted by safix"))),
            tags: Vec::new(),
        }
    }

    /// The namesake of `crate::store`'s own argv test, over this transport's
    /// three credentials: the mapped value, the master password, and the
    /// session key.
    ///
    /// Every invocation this module constructs is built here and asserted
    /// against the fixture strings, and the session key is asserted to appear
    /// in exactly one environment entry. The drill is moving the key into a
    /// `--session <key>` argument and watching this turn red.
    #[test]
    fn no_argument_vector_can_carry_a_value() {
        let value = "fixture-value";
        let master = "fixture-master-password";
        let session = "fixture-session-key";

        let every = [
            status_arguments(),
            unlock_arguments(),
            sync_arguments(),
            lock_arguments(),
            folders_arguments(),
            list_arguments(),
            search_arguments("grafana"),
            get_arguments("3a1c"),
            create_arguments(),
            edit_arguments("3a1c"),
        ];
        for arguments in &every {
            for argument in arguments {
                assert!(!argument.contains(value), "{argument} carries the value");
                assert!(
                    !argument.contains(master),
                    "{argument} carries the master password"
                );
                assert!(
                    !argument.contains(session),
                    "{argument} carries the session key"
                );
            }
        }

        let environment = session_environment(Some(session));
        assert_eq!(environment.len(), 1);
        assert_eq!(
            environment.first().map(|(name, _)| *name),
            Some(SESSION_VARIABLE)
        );
        assert_eq!(
            environment.first().map(|(_, key)| key.as_str()),
            Some(session)
        );
        assert_eq!(session_environment(None), [] as [(&str, String); 0]);
    }

    /// The payload the unlock's password travels is standard input, and the
    /// path it names is the stream rather than a file safix writes.
    #[test]
    fn the_master_password_travels_a_stream_and_never_an_environment() {
        let arguments = unlock_arguments();
        assert!(arguments.iter().any(|argument| argument == PASSWORD_FILE));
        assert!(!arguments.iter().any(|argument| argument == "--passwordenv"));
        assert_eq!(PASSWORD_FILE, "/dev/stdin");
    }

    /// An edit round-trips the whole item, held by an instrument: every member
    /// of the fetched item the declaration does not govern survives the write.
    /// The drill is building
    /// a fresh payload instead of mutating the fetched one, which turns this
    /// red on all three.
    #[test]
    fn an_edit_carries_the_rest_of_the_item_forward() {
        let held: Value = serde_json::from_str(
            r#"{
              "object": "item",
              "id": "3a1c",
              "type": 1,
              "name": "grafana",
              "folderId": "f1",
              "notes": "the operator's note",
              "favorite": true,
              "login": {
                "username": "someone-else",
                "password": "the-old-value",
                "totp": "otpauth://totp/fixture",
                "uris": [
                  { "match": null, "uri": "https://first.example.invalid" },
                  { "match": null, "uri": "https://second.example.invalid" }
                ]
              },
              "fields": [ { "name": "operator-field", "value": "kept", "type": 0 } ]
            }"#,
        )
        .expect("the fixture item parses");

        let payload = payload_of(
            Some(&held),
            "grafana",
            Some("f1"),
            &secret("the-new-value"),
            &declared_fields(),
            None,
        )
        .expect("the payload builds");
        let sent: Value =
            serde_json::from_slice(&payload).expect("the payload is the JSON the client reads");

        assert_eq!(sent.get("favorite").and_then(Value::as_bool), Some(true));
        assert_eq!(
            sent.pointer("/login/totp").and_then(Value::as_str),
            Some("otpauth://totp/fixture")
        );
        assert_eq!(
            sent.pointer("/login/uris/1/uri").and_then(Value::as_str),
            Some("https://second.example.invalid")
        );
        assert_eq!(
            sent.pointer("/fields/0/name").and_then(Value::as_str),
            Some("operator-field")
        );

        // And the three the declaration does govern moved.
        assert_eq!(
            sent.pointer("/login/password").and_then(Value::as_str),
            Some("the-new-value")
        );
        assert_eq!(
            sent.pointer("/login/username").and_then(Value::as_str),
            Some("alice@example.com")
        );
        assert_eq!(
            sent.pointer("/login/uris/0/uri").and_then(Value::as_str),
            Some("https://grafana.example.invalid")
        );
        assert_eq!(
            sent.get("notes").and_then(Value::as_str),
            Some("minted by safix")
        );
    }

    /// The memory is a hidden custom field of the item itself.
    #[test]
    fn the_memory_is_a_hidden_field_of_the_item() {
        let line = "safix-sync-v2 the-record".to_owned();
        let payload = payload_of(
            None,
            "grafana",
            None,
            &secret("the-value"),
            &ResolvedFields::default(),
            Some(&line),
        )
        .expect("the payload builds");
        let sent: Value = serde_json::from_slice(&payload).expect("the payload is JSON");

        assert_eq!(
            sent.pointer("/fields/0/name").and_then(Value::as_str),
            Some(STATE_FIELD)
        );
        assert_eq!(
            sent.pointer("/fields/0/type").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            sent.pointer("/fields/0/value").and_then(Value::as_str),
            Some(line.as_str())
        );
        assert_eq!(STATE_FIELD, "safix-sync-state");
    }

    /// A second converge leaves one memory rather than two, which is what
    /// makes the field a memory rather than a log.
    #[test]
    fn a_second_agreement_replaces_the_first_rather_than_appending() {
        let held: Value = serde_json::from_str(
            r#"{ "id": "3a1c", "fields": [
                 { "name": "safix-sync-state", "value": "safix-sync-v1 old", "type": 1 },
                 { "name": "operator-field", "value": "kept", "type": 0 }
               ] }"#,
        )
        .expect("the fixture item parses");
        let payload = payload_of(
            Some(&held),
            "grafana",
            None,
            &secret("the-value"),
            &ResolvedFields::default(),
            Some("safix-sync-v1 new"),
        )
        .expect("the payload builds");
        let sent: Value = serde_json::from_slice(&payload).expect("the payload is JSON");
        let fields = sent
            .get("fields")
            .and_then(Value::as_array)
            .expect("the payload carries fields");
        let memories = fields
            .iter()
            .filter(|field| text_at_value(field, "name").as_deref() == Some(STATE_FIELD))
            .count();
        assert_eq!(memories, 1);
        assert_eq!(fields.len(), 2);
    }

    /// The three carried fields, each round-tripping through the payload
    /// builder and the item reader.
    #[test]
    fn each_carried_field_round_trips_through_the_payload_and_the_reader() {
        let payload = payload_of(
            None,
            "grafana",
            None,
            &secret("the-value"),
            &declared_fields(),
            None,
        )
        .expect("the payload builds");
        let sent: Value = serde_json::from_slice(&payload).expect("the payload is JSON");

        let declared = declared_fields();
        let held = held_fields(&sent, &declared).expect("the fields read back");
        assert!(
            declared.diff(&held).is_empty(),
            "a field did not round trip"
        );
    }

    /// A value carrying newlines crosses whole: this transport's value channel
    /// is a JSON payload on standard input rather than a command line, so the
    /// refusal the keepassxc target makes is not one this target inherits.
    #[test]
    fn a_multi_line_value_crosses_whole() {
        let value = "first\nsecond\nthird";
        let payload = payload_of(
            None,
            "grafana",
            None,
            &secret(value),
            &ResolvedFields::default(),
            None,
        )
        .expect("the payload builds");
        let sent: Value = serde_json::from_slice(&payload).expect("the payload is JSON");
        assert_eq!(
            sent.pointer("/login/password").and_then(Value::as_str),
            Some(value)
        );
        assert!(CAPABILITIES.multiline);
    }

    /// The tags row of the shared capability table, which is what the nix
    /// half's own refusal is judged against.
    #[test]
    fn tags_are_not_a_field_this_target_carries() {
        assert_eq!(CAPABILITIES.channel(FieldName::Tags), Channel::Unsupported);
        assert_eq!(CAPABILITIES.channel(FieldName::Username), Channel::Stdin);
        assert_eq!(CAPABILITIES.channel(FieldName::Url), Channel::Stdin);
        assert_eq!(CAPABILITIES.channel(FieldName::Notes), Channel::Stdin);
    }

    #[test]
    fn a_declared_server_is_compared_without_its_trailing_slash() {
        assert!(same_server(
            "https://vault.example.org/",
            "https://vault.example.org"
        ));
        assert!(!same_server(
            "https://vault.example.org",
            "https://vault.bitwarden.com"
        ));
    }

    #[test]
    fn a_client_answer_is_read_from_its_first_brace() {
        let printed = b"Could not find dir, \"/x\"; creating it instead.\n{\"status\":\"locked\"}";
        let object = object_of(printed).expect("the answer parses");
        assert_eq!(text_at(&object, "status").as_deref(), Some("locked"));
    }
}
