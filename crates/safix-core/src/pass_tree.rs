//! gopass and passage: the two password stores that descend from `pass`, each
//! through its own command.
//!
//! Both keep a tree of encrypted text entries named by a path, so an entry safix
//! writes has the layout [`crate::pass`] gives one (the value, then a block of
//! `login:`, `url:`, `notes:` and `tags:` lines), a two-way mapping remembers in
//! the companion entry `<path>.safix-sync-state`, and one adapter serves both.
//! What differs is held by [`Tool`]: how the store is found, how an entry's
//! presence is answered, and what the command does to the bytes it is given.
//!
//! A value and every field cross on standard input and come back on standard
//! output. The entry path travels the argument vector. `rm`, `edit`,
//! `generate`, `init` and `git` are never run.
//!
//! # gopass, measured at 1.17.4
//!
//! - `gopass insert --force <path>` reads standard input to its end when it is
//!   not a terminal, several lines included, and stores it with a newline added
//!   where the last line had none. So safix always writes one closing newline
//!   and takes exactly one off what it reads, which returns every value as it
//!   was, one ending in a newline included.
//! - it stores `\r\n` as `\n`, so a value holding a carriage return is refused
//!   before it is written.
//! - `gopass show --noparsing <path>` prints a folder's listing and exits 0
//!   where the path names a folder, and exits 11 both for an absent entry and
//!   for one that did not decrypt. So presence is answered by
//!   `gopass ls --flat`, which exits 6 where no store was initialised.
//! - an entry `gopass cat` or `fscopy` stored is a MIME document whose body is
//!   encoded; `show` prints the document, so it is refused rather than pulled as
//!   its own headers.
//!
//! The stores and their mounts are gopass's own configuration, which safix does
//! not declare: a mounted store's entries are addressed `<mount>/<path>`.
//!
//! # passage, measured at 1.7.4a2
//!
//! - `passage insert --multiline --force <path>` reads standard input to its end
//!   and stores the bytes unchanged; `passage show <path>` returns them.
//! - `show` on a path that names a folder prints the folder and exits 0, so
//!   presence is answered by the `*.age` names under the store, as it is for
//!   `pass`.
//! - it needs the identities file for every verb and prints its usage text
//!   where there is none, so that is checked before any entry is read.
//! - it encrypts to the nearest `.age-recipients` above the entry, and to the
//!   identities file's own recipients where there is none.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::pass::{
    checked_body, collect_names, companion_of, confirm_record, expanded, is_companion, nothing_at,
    record_from,
};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, said};

/// The variable naming the `gopass` to run.
pub const GOPASS_OVERRIDE: &str = "SAFIX_GOPASS";

/// The variable naming the `passage` to run.
pub const PASSAGE_OVERRIDE: &str = "SAFIX_PASSAGE";

/// The exit status gopass gives where no store was initialised.
const GOPASS_NOT_INITIALIZED: i32 = 6;

/// What opens an entry gopass keeps as an encoded attachment.
const GOPASS_ATTACHMENT: &[u8] = b"\nContent-Disposition: attachment";

/// passage's settings, as `flake.safix.passage` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassageSettings {
    /// The store's directory.
    store: String,
}

/// One mapping's store half.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    /// The entry's path, as the tool itself spells one.
    path: String,
}

/// Which of the two commands a store is reached through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tool {
    /// The stores gopass's own configuration mounts.
    Gopass,
    /// One passage store, by its directory.
    Passage { root: PathBuf },
}

impl Tool {
    const fn target(&self) -> StoreTarget {
        match self {
            Self::Gopass => StoreTarget::Gopass,
            Self::Passage { .. } => StoreTarget::Passage,
        }
    }

    const fn variable(&self) -> &'static str {
        match self {
            Self::Gopass => GOPASS_OVERRIDE,
            Self::Passage { .. } => PASSAGE_OVERRIDE,
        }
    }

    fn show<'a>(&self, path: &'a str) -> Vec<&'a str> {
        match self {
            // `--unsafe` because a store may be configured to hide what `show`
            // prints, and a hidden value read back is not the value.
            Self::Gopass => vec!["show", "--noparsing", "--nofuzzysearch", "--unsafe", path],
            Self::Passage { .. } => vec!["show", path],
        }
    }

    fn insert<'a>(&self, path: &'a str) -> Vec<&'a str> {
        match self {
            Self::Gopass => vec!["insert", "--force", path],
            Self::Passage { .. } => vec!["insert", "--multiline", "--force", path],
        }
    }

    /// What the operator runs to see an entry's refusal, and its prompt, from
    /// the tool itself.
    const fn unlock(&self) -> &'static str {
        match self {
            Self::Gopass => {
                "Run gopass show on the entry yourself, so your gpg or age agent can ask for \
                 what it needs, then run safix again. safix never unlocks a key and never holds \
                 a passphrase."
            }
            Self::Passage { .. } => {
                "Run passage show on the entry yourself to see why. passage decrypts with the \
                 identities file PASSAGE_IDENTITIES_FILE names, else ~/.passage/identities; \
                 safix never unlocks one."
            }
        }
    }
}

/// One password store, for the length of one run.
pub struct PassTree {
    budget: crate::store_process::Budget,
    tool: Tool,
    program: PathBuf,
    sides: BTreeMap<String, Side>,
    /// Every entry's path, companions included.
    names: BTreeSet<String>,
}

impl PassTree {
    /// The gopass stores, checked to be initialised.
    ///
    /// # Errors
    ///
    /// [`Error::StoreToolUnavailable`] when `gopass` cannot be run and
    /// [`Error::StoreUnusable`] when it has no store.
    pub fn gopass(declared: &StoreDeclared) -> Result<Self> {
        let mut store = Self::declared(Tool::Gopass, declared)?;
        let arguments = ["ls", "--flat"];
        let finished = store.run(&arguments, None)?;
        if !finished.status.success() {
            let said = said(&finished);
            return Err(if finished.status.code() == Some(GOPASS_NOT_INITIALIZED) {
                Error::StoreUnusable {
                    target: StoreTarget::Gopass.word(),
                    place: String::from("the gopass store"),
                    reason: format!("gopass has no initialised store ({said})"),
                    remedy: String::from(
                        "Run gopass setup, or gopass clone for a store you already have.",
                    ),
                }
            } else {
                store.failure("the gopass store", &arguments, said)
            });
        }
        store.names = String::from_utf8_lossy(&finished.stdout)
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(store)
    }

    /// The declared passage store, checked to be there with an identities file.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for settings the projection does
    /// not carry in this shape, and [`Error::StoreUnusable`] when the store or
    /// the identities file is not there.
    pub fn passage(declared: &StoreDeclared) -> Result<Self> {
        let settings: PassageSettings = declared.settings(StoreTarget::Passage)?;
        let root = expanded(&settings.store);
        let unusable = |place: &Path, reason: &str, remedy: &str| Error::StoreUnusable {
            target: StoreTarget::Passage.word(),
            place: place.display().to_string(),
            reason: reason.to_owned(),
            remedy: remedy.to_owned(),
        };
        if !root.is_dir() {
            return Err(unusable(
                &root,
                "there is no passage store there",
                "Correct flake.safix.passage.store, or create the store with passage insert; \
                 safix does not create one, because that would be deciding who can read it.",
            ));
        }
        let identities = std::env::var_os("PASSAGE_IDENTITIES_FILE")
            .filter(|named| !named.is_empty())
            .map_or_else(|| expanded("~/.passage/identities"), PathBuf::from);
        if !identities.is_file() {
            return Err(unusable(
                &identities,
                "passage reads its age identities from this file, and it is not there",
                "Put your identity there, or name the file with PASSAGE_IDENTITIES_FILE.",
            ));
        }
        let mut names = BTreeSet::new();
        collect_names(&root, &root, ".age", &mut names);
        let mut store = Self::declared(Tool::Passage { root }, declared)?;
        store.names = names;
        Ok(store)
    }

    fn declared(tool: Tool, declared: &StoreDeclared) -> Result<Self> {
        let fallback = tool.target().word();
        Ok(Self {
            budget: crate::store_process::Budget::new(fallback),
            program: named(tool.variable(), fallback),
            sides: declared
                .mappings
                .iter()
                .map(|mapping| Ok((mapping.id.clone(), mapping.side(tool.target())?)))
                .collect::<Result<_>>()?,
            tool,
            names: BTreeSet::new(),
        })
    }

    const fn word(&self) -> &'static str {
        self.tool.target().word()
    }

    /// One invocation, with `body` on its standard input.
    ///
    /// The one variable set for passage is the store's directory, which is a
    /// location and no secret.
    fn run(&self, arguments: &[&str], body: Option<&[u8]>) -> Result<Output> {
        let mut command = Command::new(&self.program);
        crate::identity::configure_pinentry(&mut command);
        if let Tool::Passage { root } = &self.tool {
            command.env("PASSAGE_DIR", root);
        }
        command.args(arguments);
        self.budget.tool(self.tool.variable(), &mut command, body)
    }

    fn failure(&self, address: &str, arguments: &[&str], output: String) -> Error {
        Error::StoreToolFailed {
            target: self.word(),
            address: address.to_owned(),
            command: format!("{} {}", self.word(), arguments.join(" ")),
            output,
        }
    }

    /// What one entry holds, or none where the store has no such entry.
    fn entry(&self, path: &str) -> Result<Option<Record>> {
        if !self.names.contains(path) {
            return Ok(None);
        }
        let mut finished = self.run(&self.tool.show(path), None)?;
        let shown = Zeroizing::new(std::mem::take(&mut finished.stdout));
        let unusable = |reason: String, remedy: &str| Error::StoreUnusable {
            target: self.word(),
            place: path.to_owned(),
            reason,
            remedy: remedy.to_owned(),
        };
        if !finished.status.success() {
            return Err(unusable(
                format!("the entry did not decrypt ({})", said(&finished)),
                self.tool.unlock(),
            ));
        }
        let mut body = shown.as_slice();
        if self.tool == Tool::Gopass {
            if body.starts_with(GOPASS_ATTACHMENT) {
                return Err(unusable(
                    String::from("gopass keeps it as an encoded attachment, not as text"),
                    "Store the value as text, with gopass insert, before mapping it.",
                ));
            }
            body = body.strip_suffix(b"\n").unwrap_or(body);
        }
        record_from(body).map(Some)
    }

    fn body(&self, path: &str, record: &Record) -> Result<Zeroizing<Vec<u8>>> {
        let mut body = checked_body(self.word(), path, record)?;
        if self.tool == Tool::Gopass {
            if body.contains(&b'\r') || body.starts_with(GOPASS_ATTACHMENT) {
                return Err(Error::StoreWriteRefused {
                    target: self.word(),
                    address: path.to_owned(),
                    reason: String::from(
                        "gopass treats the record as an attachment or changes a carriage return",
                    ),
                    remedy: String::from("Store an encoding of it, such as base64, as the entry."),
                });
            }
            body.push(b'\n');
        }
        Ok(body)
    }

    fn put(&mut self, path: &str, record: &Record) -> Result<()> {
        let body = self.body(path, record)?;
        let arguments = self.tool.insert(path);
        let finished = self.run(&arguments, Some(&body))?;
        if !finished.status.success() {
            return Err(self.failure(path, &arguments, said(&finished)));
        }
        self.names.insert(path.to_owned());
        confirm_record(self.word(), path, record, self.entry(path)?)
    }
}

impl Endpoint for PassTree {
    fn unauthenticated(&self, _address: &str) -> Option<&Path> {
        match &self.tool {
            Tool::Passage { root } => Some(root),
            Tool::Gopass => None,
        }
    }

    fn target(&self) -> &'static str {
        self.word()
    }

    /// Every field on standard input: the whole body crosses there.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Stdin,
            url: Channel::Stdin,
            notes: Channel::Stdin,
            tags: Channel::Stdin,
            multiline: true,
        }
    }

    fn recheck(
        &self,
        address: &str,
        existing: Existing,
        value: Option<&Secret>,
        fields: &ResolvedFields,
    ) -> Result<()> {
        self.vouch(address, existing == Existing::Present)?;
        crate::endpoint::unchanged(self, address, existing, value, fields)
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        self.body(address, record).map(drop)
    }

    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        Ok(self.entry(address)?.map(|record| Reading {
            record,
            memory: None,
        }))
    }

    fn vouch(&self, address: &str, found: bool) -> Result<()> {
        match &self.tool {
            Tool::Passage { root } if !found => nothing_at(self.word(), root, address, ".age"),
            Tool::Gopass if !found => {
                let arguments = ["ls", "--flat"];
                let output = self.run(&arguments, None)?;
                if !output.status.success() {
                    return Err(self.failure(address, &arguments, said(&output)));
                }
                if String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line == address)
                {
                    return Err(Error::StoreMoved {
                        target: self.target(),
                        address: address.to_owned(),
                        reason: String::from("an entry appeared at that path"),
                    });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        self.entry(&companion_of(address)).ok()??.value
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        if record.value.is_none() {
            return Err(Error::NoValueRead);
        }
        self.put(address, record)?;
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
        let record = Record {
            value: Some(memory.duplicate()),
            fields: ResolvedFields::default(),
        };
        self.put(&companion_of(address), &record)
    }

    fn list(&self) -> Result<Vec<String>> {
        Ok(self.names.iter().cloned().collect())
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
        crate::target_report::absent(self.word(), mapping, address, mode, existing)
    }

    fn refuses(&self, error: &Error) -> bool {
        crate::target_report::refuses(error)
    }

    fn failed(&self, address: &str, output: String) -> Error {
        crate::target_report::failed(self.word(), address, output)
    }
}

impl StoreEndpoint for PassTree {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(|side| side.path.clone())
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        match &self.tool {
            Tool::Gopass => String::from("the gopass store"),
            Tool::Passage { root } => root.display().to_string(),
        }
    }

    fn is_companion(&self, address: &str) -> bool {
        is_companion(address)
    }
}
