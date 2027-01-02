//! One assignment in a dotenv file encrypted whole with age, which is what
//! secretspec's `age` provider keeps.
//!
//! The file is one ciphertext, so changing a line means encrypting every line
//! again, and that replaces the file's recipients. An age header names an SSH
//! recipient by a four-byte tag and every other recipient by nothing
//! ([`crate::age_header`]), and decrypting proves the bytes and not who they
//! were encrypted to. So safix cannot keep a recipient it was not told about,
//! and cannot warn that one is missing: every mode that writes needs the
//! complete list declared on the file, as
//! `flake.safix.ageDotenv.files.<name>.allRecipientsAfterWrite`, and whoever is
//! not on it loses the file at the next write. A pull needs no list.
//!
//! Both directions run through `age` itself, the plaintext on its standard
//! output and standard input. The recipients travel the argument vector; they
//! are public keys.
//!
//! # What a write proves before the file changes
//!
//! The candidate ([`crate::foreign::Candidate`]) is decrypted with the
//! operator's own identities before it replaces the file. That is what refuses
//! a list leaving out every identity safix reads with, whatever kind of
//! identity it is, and it is the read-back of the whole file at once.
//!
//! # The plaintext
//!
//! Read by [`crate::import::dotenv`], and edited by replacing the bytes of one
//! value: every other line, comment and blank line keeps its bytes, and so do
//! the line's own `export`, spacing and trailing comment. A new key is appended.
//!
//! # The two-way memory
//!
//! A comment line in the same file, `# safix-sync-state <KEY> <agreement>`,
//! which every dotenv reader skips.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ciphertext::{self, Format, Identities, Source};
use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::error::{Error, Result};
use crate::foreign::{self, Candidate};
use crate::import::dotenv;
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};
use crate::workspace::Workspace;

/// What opens the comment remembering a two-way agreement.
const STATE_COMMENT: &str = "# safix-sync-state ";

const TARGET: &str = StoreTarget::AgeDotenv.word();

const CREATE: &str = "safix writes only into a file that exists. Create it with \
     age --encrypt --recipient <recipient>... --output <file> <plaintext>, or correct the \
     declared path.";

/// The target's settings, as `flake.safix.ageDotenv` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    files: BTreeMap<String, Declared>,
}

/// One encrypted file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    /// Absolute, under `~/`, or relative to the repository root.
    path: String,
    /// Every recipient the file has after a write; empty where only pulls name
    /// the file.
    #[serde(rename = "allRecipientsAfterWrite")]
    recipients: Vec<String>,
}

/// One mapping's store half, as `flake.safix.ageDotenv.mappings.<id>` declares
/// it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    /// The name of the declared file.
    file: String,
    /// The assignment's key.
    key: String,
}

fn address_of(side: &Side) -> String {
    format!("{}#{}", side.file, side.key)
}

/// One declared file, resolved.
struct Place {
    path: PathBuf,
    recipients: Vec<String>,
}

/// The declared files, for the length of one run.
pub struct AgeDotenv {
    budget: crate::store_process::Budget,
    identities: Identities,
    sides: BTreeMap<String, Side>,
    places: BTreeMap<String, Place>,
    addresses: BTreeMap<String, Side>,
    /// Each file's decrypted text, by name, so one run decrypts a file once
    /// however many mappings name it.
    texts: RefCell<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl AgeDotenv {
    /// The declared target, refusing before any file is read.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a declaration the projection
    /// does not carry in this shape, [`Error::StoreModeRefused`] for a mode that
    /// writes a file declaring no recipients, and [`Error::StoreUnusable`] for a
    /// file in safix's own storage.
    pub fn open(workspace: &Workspace, declared: &StoreDeclared) -> Result<Self> {
        let settings: Settings = declared.settings(StoreTarget::AgeDotenv)?;
        let mut sides = BTreeMap::new();
        let mut places = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        for mapping in &declared.mappings {
            let side: Side = mapping.side(StoreTarget::AgeDotenv)?;
            let Some(file) = settings.files.get(&side.file) else {
                return Err(Error::StoreDeclarationUnreadable {
                    option: StoreTarget::AgeDotenv.option(),
                    mapping: Some(mapping.id.clone()),
                    cause: format!("no declared file is named {}", side.file),
                });
            };
            let mode = StoreTarget::AgeDotenv.mode(&mapping.mode);
            if file.recipients.is_empty() && mode != "age-dotenv-to-safix" {
                return Err(Error::StoreModeRefused {
                    target: TARGET,
                    mapping: mapping.id.clone(),
                    mode,
                    reason: String::from(
                        "a write encrypts the whole file again, and \
                         allRecipientsAfterWrite does not say to whom",
                    ),
                });
            }
            if !places.contains_key(&side.file) {
                let path = foreign::locate(workspace, &file.path);
                foreign::refuse_governed(workspace, TARGET, &file.path, &path)?;
                places.insert(
                    side.file.clone(),
                    Place {
                        path,
                        recipients: file.recipients.clone(),
                    },
                );
            }
            addresses.insert(address_of(&side), side.clone());
            sides.insert(mapping.id.clone(), side);
        }
        Ok(Self {
            identities: Identities::from_environment()?,
            budget: crate::store_process::Budget::new(TARGET),
            sides,
            places,
            addresses,
            texts: RefCell::new(BTreeMap::new()),
        })
    }

    fn declared(&self, address: &str) -> Result<(&Side, &Place)> {
        self.addresses
            .get(address)
            .and_then(|side| self.places.get(&side.file).map(|place| (side, place)))
            .ok_or_else(|| Error::StoreDeclarationUnreadable {
                option: StoreTarget::AgeDotenv.option(),
                mapping: None,
                cause: format!("no mapping declares {address}"),
            })
    }

    /// The text of one encrypted file.
    fn decrypt(&self, name: &str, path: PathBuf) -> Result<Zeroizing<Vec<u8>>> {
        let source = Source {
            path,
            format: Format::Age,
            key: String::new(),
        };
        ciphertext::store_age(&source, &self.identities, &self.budget).map_err(|cause| {
            if matches!(cause, Error::StoreUnusable { .. }) {
                return cause;
            }
            Error::StoreUnusable {
                target: TARGET,
                place: name.to_owned(),
                reason: format!("age did not decrypt it: {cause}"),
                remedy: String::from(
                    "safix reads it with your own identities; ask the file's owner to add you \
                     if none of them is a recipient.",
                ),
            }
        })
    }

    /// The encrypted bytes of a declared file, refused where age would ask a
    /// question safix has no answer for.
    fn ciphertext(name: &str, place: &Place) -> Result<Vec<u8>> {
        let bytes = foreign::read(TARGET, name, &place.path, CREATE)?;
        let header = crate::age_header::stanzas(&bytes).map_err(|cause| Error::StoreUnusable {
            target: TARGET,
            place: name.to_owned(),
            reason: format!("it is not an age file: {cause}"),
            remedy: String::from("Name a dotenv file encrypted whole with age."),
        })?;
        if header.iter().any(|stanza| stanza.kind == "scrypt") {
            return Err(Error::StoreUnusable {
                target: TARGET,
                place: name.to_owned(),
                reason: String::from("it is encrypted with a passphrase"),
                remedy: String::from(
                    "safix never asks for another tool's passphrase. Encrypt the file to \
                     recipients instead.",
                ),
            });
        }
        Ok(bytes)
    }

    /// Run `look` over the file's text, decrypting it the first time.
    fn with_text<T>(&self, name: &str, place: &Place, look: impl Fn(&[u8]) -> T) -> Result<T> {
        if let Some(text) = self.texts.borrow().get(name) {
            return Ok(look(text));
        }
        Self::ciphertext(name, place)?;
        let text = self.decrypt(name, place.path.clone())?;
        let seen = look(&text);
        self.texts.borrow_mut().insert(name.to_owned(), text);
        Ok(seen)
    }

    /// Replace the file with one whose text is `edit` of its present text.
    fn rewrite(
        &self,
        address: &str,
        edit: impl Fn(&[u8]) -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        let (side, place) = self.declared(address)?;
        let seen = Self::ciphertext(&side.file, place)?;
        let current = self.decrypt(&side.file, place.path.clone())?;
        if self
            .texts
            .borrow()
            .get(&side.file)
            .is_some_and(|before| **before != *current)
        {
            return Err(Error::StoreMoved {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from("the file changed after safix read it"),
            });
        }
        let text = edit(&current)?;
        let armored = seen.trim_ascii_start().starts_with(b"-----BEGIN");
        let refused = |reason: String, remedy: &str| Error::StoreWriteRefused {
            target: TARGET,
            address: address.to_owned(),
            reason,
            remedy: remedy.to_owned(),
        };
        let encrypted =
            ciphertext::encrypt_age(&place.path, &text, &place.recipients, armored, &self.budget)
                .map_err(|cause| {
                if matches!(cause, Error::StoreUnusable { .. }) {
                    return cause;
                }
                refused(
                    format!("age did not encrypt it: {cause}"),
                    "Correct allRecipientsAfterWrite; the file is unchanged.",
                )
            })?;
        let candidate = Candidate::beside(&place.path, seen, &encrypted)?;
        let held = self
            .decrypt(&side.file, candidate.path().to_path_buf())
            .map_err(|cause| {
                if self.budget.timed_out() {
                    return cause;
                }
                refused(
                    String::from(
                        "none of allRecipientsAfterWrite is an identity safix reads with, so \
                         this write would lock you out",
                    ),
                    "Add your own recipient to allRecipientsAfterWrite; safix keygen prints it. \
                     The file is unchanged.",
                )
            })?;
        if *held != *text {
            return Err(Error::StoreWriteNotHeld {
                target: TARGET,
                address: address.to_owned(),
            });
        }
        candidate.publish(TARGET, address)?;
        self.texts.borrow_mut().insert(side.file.clone(), held);
        Ok(())
    }

    fn unreadable(address: &str, reason: &str) -> Error {
        Error::StoreUnusable {
            target: TARGET,
            place: address.to_owned(),
            reason: reason.to_owned(),
            remedy: String::from(
                "Correct the file with the tool that owns it. safix reads what every dotenv \
                 reader reads alike.",
            ),
        }
    }

    /// The assignment of one key in a text.
    fn find(address: &str, key: &str, text: &[u8]) -> Result<Option<dotenv::Located>> {
        let file =
            dotenv::locate(text).map_err(|cause| Self::unreadable(address, &cause.to_string()))?;
        let mut found = file.assignments.into_iter().filter(|one| one.key == key);
        let first = found.next();
        if let Some(second) = found.next() {
            return Err(Error::StoreAddressAmbiguous {
                target: TARGET,
                address: address.to_owned(),
                matches: format!(
                    "the file assigns the key on line {} and again on line {}",
                    first.map_or(0, |one| one.line),
                    second.line
                ),
                remedy: String::from("Remove one of the two assignments."),
            });
        }
        Ok(first)
    }

    fn encode(address: &str, value: &Secret) -> Result<Zeroizing<Vec<u8>>> {
        if value.is_empty() {
            return Err(Error::StoreWriteRefused {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from("an empty assignment would read back as absent"),
                remedy: String::from("Use a non-empty value or a different store."),
            });
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
        value
            .write_to(&mut *bytes)
            .map_err(|cause| Error::SecretRead { cause })?;
        dotenv::encode(&bytes).map_err(|reason| Error::StoreWriteRefused {
            target: TARGET,
            address: address.to_owned(),
            reason: reason.to_owned(),
            remedy: String::from("Store an encoding of it, such as base64, as the entry."),
        })
    }

    /// `text` with `value` assigned to `key`.
    fn assigned(
        address: &str,
        key: &str,
        value: &Secret,
        text: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let encoded = Self::encode(address, value)?;
        Ok(match Self::find(address, key, text)? {
            Some(held) => dotenv::replace_value(text, &held.value_span, &encoded),
            None => dotenv::append(text, key, &encoded),
        })
    }

    /// `text` with the agreement for `key` recorded.
    fn remembered(key: &str, memory: &Secret, text: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut line = Zeroizing::new(format!("{STATE_COMMENT}{key} ").into_bytes());
        memory
            .write_to(&mut *line)
            .map_err(|cause| Error::SecretRead { cause })?;
        let file = dotenv::locate(text)?;
        Ok(match state_span(key, text, &file.comments) {
            Some(span) => dotenv::splice(text, &span, &line),
            None => dotenv::append_line(text, &line),
        })
    }
}

/// The comment line remembering one key's agreement.
fn state_span(
    key: &str,
    text: &[u8],
    comments: &[std::ops::Range<usize>],
) -> Option<std::ops::Range<usize>> {
    let opening = format!("{STATE_COMMENT}{key} ");
    comments
        .iter()
        .find(|span| {
            text.get((*span).clone())
                .is_some_and(|line| line.starts_with(opening.as_bytes()))
        })
        .cloned()
}

impl Endpoint for AgeDotenv {
    fn unauthenticated(&self, address: &str) -> Option<&std::path::Path> {
        Some(&self.declared(address).ok()?.1.path)
    }

    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: a dotenv line is a key and a value.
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
        let (side, place) = self.declared(address)?;
        let found = self.with_text(&side.file, place, |text| {
            Self::find(address, &side.key, text)
        })??;
        let Some(found) = found else {
            return Ok(None);
        };
        let value = found
            .value
            .map_err(|reason| Self::unreadable(address, reason))?;
        Ok(Some(Reading {
            record: Record {
                value: if value.is_empty() { None } else { Some(value) },
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        let (side, place) = self.declared(address).ok()?;
        self.with_text(&side.file, place, |text| {
            let file = dotenv::locate(text).ok()?;
            let span = state_span(&side.key, text, &file.comments)?;
            let start = span
                .start
                .checked_add(STATE_COMMENT.len())?
                .checked_add(side.key.len())?
                .checked_add(1)?;
            let mut remembered = text.get(start..span.end)?.trim_ascii_end();
            Secret::read_from(&mut remembered).ok()
        })
        .ok()?
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        let value = record.value.as_ref().ok_or(Error::NoValueRead)?;
        Self::encode(address, value).map(drop)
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
        let key = self.declared(address)?.0.key.clone();
        self.rewrite(address, |text| {
            let assigned = Self::assigned(address, &key, value, text)?;
            match memory {
                Some(memory) => Self::remembered(&key, memory, &assigned),
                None => Ok(assigned),
            }
        })
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        let key = self.declared(address)?.0.key.clone();
        self.rewrite(address, |text| Self::remembered(&key, memory, text))
    }

    /// Nothing: every other line is somebody else's.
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

impl StoreEndpoint for AgeDotenv {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(address_of)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the declared age files")
    }
}
