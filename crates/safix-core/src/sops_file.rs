//! One value in a SOPS file safix does not govern: another project's
//! `secrets.yaml`, a file another tool owns.
//!
//! safix's own entries are SOPS documents too, but their recipients, their
//! data key and their layout are safix's. Here all three are somebody else's,
//! and this target changes none of them: a write goes through
//! `sops set --value-stdin`, the invocation [`crate::ciphertext`] writes
//! safix's own documents with, which keeps the recipients and the data key it
//! finds, the key order, the comments, and the ciphertext of every value it was
//! not asked to change. That was measured with sops 3.13.3 and is what
//! `crates/safix/tests/sops_file.rs` asserts.
//!
//! The value crosses on standard input. The key path and the file name travel
//! the argument vector; the file itself shows both in the clear.
//!
//! # What a write proves before the file changes
//!
//! sops edits a candidate beside the file ([`crate::foreign::Candidate`]), and
//! the file is replaced only once the candidate shows that:
//!
//! - the value is encrypted. Whether sops encrypts a key is the file's own rule
//!   (`encrypted_regex`, `unencrypted_suffix` and the others), so a key that is
//!   not encrypted already is first set to a word that is no secret, and the
//!   write is refused if that word stays readable;
//! - nothing else moved: every other value's ciphertext, and the recipients and
//!   wrapped data key in the metadata, are what they were;
//! - decrypting it gives back the value written.
//!
//! # Addressing
//!
//! `<file>#<key>`, the key path `/`-separated as `sopsKey` is, a list item by
//! its number. A key whose own name holds a `/` cannot be addressed.
//!
//! # The two-way memory
//!
//! In the same file, encrypted under the same rule check: under the top-level
//! key `safix-sync-state` in YAML and JSON, and as a second key beside the
//! mapped one in dotenv and INI, whose shape has no room for a nested one.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ciphertext::{self, Format, Identities, Selected, Source};
use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::error::{Error, Result};
use crate::foreign::{self, Candidate};
use crate::secret::Secret;
use crate::sops::document;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};
use crate::workspace::Workspace;

/// The key a two-way mapping's agreement is kept under, in YAML and JSON.
///
/// `modules/flake/safix/sops-file.nix` refuses a declaration naming it.
pub const STATE_KEY: &str = "safix-sync-state";

/// What opens the companion key's name in a dotenv file, whose key names hold
/// no `-`.
pub const STATE_PREFIX: &str = "SAFIX_SYNC_STATE_";

/// The word a key the file does not yet encrypt is probed with.
const PROBE: &str = "safix-probe";

const TARGET: &str = StoreTarget::SopsFile.word();

const CREATE: &str = "safix writes only into a file that exists, because creating one would be \
     deciding its recipients. Create it with sops, or correct the mapping's file.";

/// One mapping's store half, as `flake.safix.sopsFile.mappings.<id>` declares
/// it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    /// The SOPS file: absolute, under `~/`, or relative to the repository root.
    pub file: String,
    /// The key path inside it, `/`-separated.
    pub key: String,
    /// The file's format, or none to read it off the file's extension.
    pub format: Option<Format>,
}

/// The address a store half names, as every report spells it.
fn address_of(side: &Side) -> String {
    format!("{}#{}", side.file, side.key)
}

/// One mapped key, resolved.
struct Place {
    declared: String,
    path: PathBuf,
    format: Format,
    key: Vec<String>,
}

impl Place {
    fn source(&self) -> Source {
        Source {
            path: self.path.clone(),
            format: self.format,
            key: String::new(),
        }
    }

    /// The key the agreement for this place is kept under.
    fn companion(&self) -> Vec<String> {
        let mut beside = self.key.clone();
        match (self.format, beside.last_mut()) {
            (Format::Dotenv, Some(name)) => name.insert_str(0, STATE_PREFIX),
            (Format::Ini, Some(name)) => {
                name.push('.');
                name.push_str(STATE_KEY);
            }
            _ => return vec![STATE_KEY.to_owned(), self.key.join("/")],
        }
        beside
    }
}

/// The declared SOPS files, for the length of one run.
pub struct SopsFile {
    budget: crate::store_process::Budget,
    identities: Identities,
    sides: BTreeMap<String, Side>,
    places: BTreeMap<String, Place>,
    /// Each file's decrypted document as JSON, by path, so one run decrypts a
    /// file once however many mappings name it.
    documents: RefCell<BTreeMap<PathBuf, Secret>>,
}

impl SopsFile {
    /// The declared target, refusing a file safix governs before any mapping is
    /// read.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a store half the projection
    /// does not carry in this shape, and [`Error::StoreUnusable`] for a file in
    /// safix's own storage or one whose format its name does not tell.
    pub fn open(workspace: &Workspace, declared: &StoreDeclared) -> Result<Self> {
        let mut sides = BTreeMap::new();
        let mut places = BTreeMap::new();
        for mapping in &declared.mappings {
            let side: Side = mapping.side(StoreTarget::SopsFile)?;
            let path = foreign::locate(workspace, &side.file);
            foreign::refuse_governed(workspace, TARGET, &side.file, &path)?;
            let format = match side.format {
                Some(format) => format,
                None => Format::from_path(&path).map_err(|_| Error::StoreUnusable {
                    target: TARGET,
                    place: side.file.clone(),
                    reason: String::from("its name does not say which SOPS format it is"),
                    remedy: String::from(
                        "Declare the mapping's format: yaml, json, dotenv or ini.",
                    ),
                })?,
            };
            if matches!(format, Format::Binary | Format::Age) {
                return Err(Error::StoreUnusable {
                    target: TARGET,
                    place: side.file.clone(),
                    reason: String::from("a file of this format holds one value and no keys"),
                    remedy: String::from("Name a YAML, JSON, dotenv or INI SOPS file."),
                });
            }
            places.insert(
                address_of(&side),
                Place {
                    declared: side.file.clone(),
                    path,
                    format,
                    key: side.key.split('/').map(str::to_owned).collect(),
                },
            );
            sides.insert(mapping.id.clone(), side);
        }
        Ok(Self {
            identities: absolute(Identities::from_environment()?),
            budget: crate::store_process::Budget::new(TARGET),
            sides,
            places,
            documents: RefCell::new(BTreeMap::new()),
        })
    }

    fn place(&self, address: &str) -> Result<&Place> {
        self.places
            .get(address)
            .ok_or_else(|| Error::StoreDeclarationUnreadable {
                option: StoreTarget::SopsFile.option(),
                mapping: None,
                cause: format!("no mapping declares {address}"),
            })
    }

    /// The document at `source`, decrypted to JSON in memory.
    fn decrypt(&self, place: &Place, source: &Source) -> Result<Secret> {
        ciphertext::store_document(source, &self.identities, &self.budget).map_err(|cause| {
            if matches!(cause, Error::StoreUnusable { .. }) {
                return cause;
            }
            Error::StoreUnusable {
                target: TARGET,
                place: place.declared.clone(),
                reason: format!("sops did not decrypt it: {cause}"),
                remedy: String::from(
                    "Run sops decrypt on the file to see why. safix reads it with your own \
                     identities, the ones it reads its own files with; ask the file's owner to \
                     add one if none is a recipient.",
                ),
            }
        })
    }

    /// What the file holds at one key.
    fn select(&self, address: &str, place: &Place, key: &[String]) -> Result<Option<Secret>> {
        if !self.documents.borrow().contains_key(&place.path) {
            foreign::read(TARGET, &place.declared, &place.path, CREATE)?;
            let document = self.decrypt(place, &place.source())?;
            self.documents
                .borrow_mut()
                .insert(place.path.clone(), document);
        }
        let documents = self.documents.borrow();
        let Some(document) = documents.get(&place.path) else {
            return Ok(None);
        };
        select(address, document, key)
    }

    /// Set every key in one candidate, prove it, and replace the file with it.
    fn put(&self, address: &str, place: &Place, sets: &[(Vec<String>, &Secret)]) -> Result<()> {
        let seen = foreign::read(TARGET, &place.declared, &place.path, CREATE)?;
        let before = public_text(place, &seen)?;
        let candidate = Candidate::beside(&place.path, seen.clone(), &seen)?;
        let source = Source {
            path: candidate.path().to_path_buf(),
            ..place.source()
        };
        if let Some(held) = self.documents.borrow().get(&place.path)
            && !held.equals(&self.decrypt(place, &source)?)
        {
            return Err(Error::StoreMoved {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from("the file changed after safix read it"),
            });
        }
        for (key, value) in sets {
            let index = document::index_of(&before, key)?;
            if !document::encrypts(&before, key)? {
                let probe = Secret::read_from(&mut PROBE.as_bytes())?;
                self.set(place, &source, key, &index, &probe)?;
                let probed = foreign::read(TARGET, &place.declared, candidate.path(), CREATE)?;
                if !document::encrypts(&public_text(place, &probed)?, key)? {
                    return Err(Error::StoreWriteRefused {
                        target: TARGET,
                        address: address.to_owned(),
                        reason: format!(
                            "the file's own SOPS rules leave '{}' unencrypted",
                            key.join("/")
                        ),
                        remedy: String::from(
                            "Name a key those rules encrypt, or have the file's owner change \
                             them; the sops section at the end of the file shows them. A two-way \
                             mapping also needs its record encrypted, under safix-sync-state.",
                        ),
                    });
                }
            }
            self.set(place, &source, key, &index, value)?;
        }

        let written = foreign::read(TARGET, &place.declared, candidate.path(), CREATE)?;
        let keys: Vec<&[String]> = sets.iter().map(|(key, _)| key.as_slice()).collect();
        if !document::differs_only_at(&before, &public_text(place, &written)?, &keys)? {
            return Err(Error::StoreWriteRefused {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from(
                    "sops would have changed more of the file than the mapped value",
                ),
                remedy: String::from(
                    "Re-encrypt the file once with your own sops and review that change, then \
                     run safix again.",
                ),
            });
        }
        let document = self.decrypt(place, &source)?;
        for (key, value) in sets {
            let held = select(address, &document, key)?;
            if !held.is_some_and(|held| held.equals(value)) {
                return Err(Error::StoreWriteNotHeld {
                    target: TARGET,
                    address: address.to_owned(),
                });
            }
        }
        candidate.publish(TARGET, address)?;
        self.documents
            .borrow_mut()
            .insert(place.path.clone(), document);
        Ok(())
    }

    /// One `sops set`, run in the file's own directory so that the layout a
    /// `.sops.yaml` there asks for is the one sops writes.
    fn set(
        &self,
        place: &Place,
        source: &Source,
        key: &[String],
        index: &str,
        value: &Secret,
    ) -> Result<()> {
        let keyed = Source {
            key: key.join("/"),
            ..source.clone()
        };
        ciphertext::set_text(
            &keyed,
            index,
            value,
            &self.identities,
            place.path.parent(),
            &self.budget,
        )
    }
}

/// The identity files by absolute path, because sops runs in the mapped file's
/// directory.
fn absolute(mut identities: Identities) -> Identities {
    let made = |path: PathBuf| std::path::absolute(&path).unwrap_or(path);
    identities.age_key_file = identities.age_key_file.map(made);
    identities.gnupg_home = identities.gnupg_home.map(made);
    identities.age_ssh_key_paths = identities.age_ssh_key_paths.into_iter().map(made).collect();
    identities
}

/// The file as text: a SOPS document is, whatever its values are.
fn public_text(place: &Place, bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::StoreUnusable {
        target: TARGET,
        place: place.declared.clone(),
        reason: String::from("it is not text, so it is not a SOPS document"),
        remedy: String::from("Name a YAML, JSON, dotenv or INI SOPS file."),
    })
}

fn select(address: &str, document: &Secret, key: &[String]) -> Result<Option<Secret>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(document.len()));
    document
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    match ciphertext::select(&bytes, key) {
        Selected::Absent => Ok(None),
        Selected::Value(value) => Ok(Some(value)),
        Selected::NotOneValue => Err(Error::StoreUnusable {
            target: TARGET,
            place: address.to_owned(),
            reason: String::from("the key path does not end at one value"),
            remedy: String::from(
                "Extend the key path to a single value, or shorten it if it goes through one.",
            ),
        }),
    }
}

impl Endpoint for SopsFile {
    fn unauthenticated(&self, address: &str) -> Option<&std::path::Path> {
        Some(&self.places.get(address)?.path)
    }

    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: a key path names one value and nothing beside it.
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
        let place = self.place(address)?;
        let Some(value) = self.select(address, place, &place.key)? else {
            return Ok(None);
        };
        Ok(Some(Reading {
            record: Record {
                value: if value.is_empty() { None } else { Some(value) },
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        let place = self.place(address).ok()?;
        self.select(address, place, &place.companion()).ok()?
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        let value = record.value.as_ref().ok_or(Error::NoValueRead)?;

        if value.is_empty() || !value.is_utf8() {
            return Err(Error::StoreWriteRefused {
                target: TARGET,
                address: address.to_owned(),
                reason: String::from("a mapped SOPS value must be non-empty UTF-8 text"),
                remedy: String::from("Store an encoding of it, such as base64, as the entry."),
            });
        }
        Ok(())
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
        self.check_write(address, record)?;
        let place = self.place(address)?;
        let mut sets = vec![(place.key.clone(), value)];
        if let Some(memory) = memory {
            sets.push((place.companion(), memory));
        }
        self.put(address, place, &sets)
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        let place = self.place(address)?;
        self.put(address, place, &[(place.companion(), memory)])
    }

    /// Nothing: every other key in the file is somebody else's.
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

impl StoreEndpoint for SopsFile {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(address_of)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the declared SOPS files")
    }
}
