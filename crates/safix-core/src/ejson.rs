//! One value in an EJSON file, read into safix through `ejson decrypt`.
//!
//! Reading is the only direction. `ejson` has no command that takes a value:
//! its documented way to add one is to write it into the file in the clear and
//! then run `ejson encrypt`, which would put the plaintext on disk. So the modes
//! that write are refused, at evaluation and here.
//!
//! `ejson decrypt <file>` prints the whole document with every value in the
//! clear, whichever one was wanted. safix reads that into memory it wipes and
//! takes one key; the other values are never kept, compared or shown. The
//! `-o` option, which writes the plaintext to a file, is never used.
//!
//! Measured with ejson 1.6.0, whose decryption fails as a whole when the file
//! names no public key, when the key directory holds no private key for it, and
//! when any value that ejson would encrypt is still in the clear.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ciphertext::{self, Selected};
use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::foreign;
use crate::secret::Secret;
use crate::target_report::{
    StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, bytes_of, said,
};
use crate::workspace::Workspace;

/// The variable naming the `ejson` to run.
pub const EJSON_OVERRIDE: &str = "SAFIX_EJSON";

const TARGET: &str = StoreTarget::Ejson.word();

/// Why no mode writes, completing "which the ejson target cannot honour:".
const NO_WRITE: &str = "ejson encrypts only what a file already holds in the clear, so there is \
     no way in that keeps the value off the disk";

/// The target's settings, as `flake.safix.ejson` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The directory of private keys, or none for ejson's own default.
    keydir: Option<String>,
}

/// One mapping's store half.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    /// The EJSON file: absolute, under `~/`, or relative to the repository root.
    file: String,
    /// The path to one value, `/`-separated.
    key: String,
}

impl Side {
    fn address(&self) -> String {
        format!("{}#{}", self.file, self.key)
    }
}

/// The declared EJSON files, for the length of one run.
pub struct Ejson {
    budget: crate::store_process::Budget,
    program: PathBuf,
    keydir: Option<PathBuf>,
    sides: BTreeMap<String, Side>,
    places: BTreeMap<String, (Side, PathBuf)>,
    /// Each file's decrypted document, by path.
    documents: RefCell<BTreeMap<PathBuf, Secret>>,
}

impl Ejson {
    /// The declared target, refusing a mode that writes before any file is read.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a declaration the projection
    /// does not carry in this shape, and [`Error::StoreModeRefused`] for any mode
    /// but `ejson-to-safix`.
    pub fn open(workspace: &Workspace, declared: &StoreDeclared) -> Result<Self> {
        let settings: Settings = declared.settings(StoreTarget::Ejson)?;
        let mut sides = BTreeMap::new();
        let mut places = BTreeMap::new();
        for mapping in &declared.mappings {
            let mode = StoreTarget::Ejson.mode(&mapping.mode);
            if mode != "ejson-to-safix" {
                return Err(Error::StoreModeRefused {
                    target: TARGET,
                    mapping: mapping.id.clone(),
                    mode,
                    reason: NO_WRITE.to_owned(),
                });
            }
            let side: Side = mapping.side(StoreTarget::Ejson)?;
            let path = foreign::locate(workspace, &side.file);
            places.insert(side.address(), (side.clone(), path));
            sides.insert(mapping.id.clone(), side);
        }
        Ok(Self {
            program: named(EJSON_OVERRIDE, "ejson"),
            budget: crate::store_process::Budget::new(TARGET),
            keydir: settings
                .keydir
                .map(|keydir| foreign::locate(workspace, &keydir)),
            sides,
            places,
            documents: RefCell::new(BTreeMap::new()),
        })
    }

    /// One file, decrypted whole into memory.
    fn decrypt(&self, side: &Side, path: &PathBuf) -> Result<Secret> {
        foreign::read(
            TARGET,
            &side.file,
            path,
            "Correct the mapping's file; safix never creates an EJSON file.",
        )?;
        let mut command = Command::new(&self.program);
        if let Some(keydir) = &self.keydir {
            command.arg("--keydir").arg(keydir);
        }
        command.arg("decrypt").arg(path);
        let mut finished = self.budget.tool(EJSON_OVERRIDE, &mut command, None)?;
        let shown = Zeroizing::new(std::mem::take(&mut finished.stdout));
        if !finished.status.success() {
            return Err(Error::StoreUnusable {
                target: TARGET,
                place: side.file.clone(),
                reason: format!("ejson did not decrypt it ({})", said(&finished)),
                remedy: String::from(
                    "ejson needs the private key for the file's _public_key in its key \
                     directory: flake.safix.ejson.keydir, else EJSON_KEYDIR, else \
                     /opt/ejson/keys. If it says invalid message format, a value in the file is \
                     not encrypted yet; run ejson encrypt on it.",
                ),
            });
        }
        Secret::read_from(&mut shown.as_slice())
    }

    fn no_write(address: &str) -> Error {
        Error::StoreWriteRefused {
            target: TARGET,
            address: address.to_owned(),
            reason: NO_WRITE.to_owned(),
            remedy: String::from("Declare the mapping ejson-to-safix."),
        }
    }
}

impl Endpoint for Ejson {
    fn unauthenticated(&self, address: &str) -> Option<&std::path::Path> {
        Some(&self.places.get(address)?.1)
    }

    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: a key names one value and nothing beside it.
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
        let Some((side, path)) = self.places.get(address) else {
            return Err(Error::StoreDeclarationUnreadable {
                option: StoreTarget::Ejson.option(),
                mapping: None,
                cause: format!("no mapping declares {address}"),
            });
        };
        if !self.documents.borrow().contains_key(path) {
            let document = self.decrypt(side, path)?;
            self.documents.borrow_mut().insert(path.clone(), document);
        }
        let documents = self.documents.borrow();
        let Some(document) = documents.get(path) else {
            return Ok(None);
        };
        let bytes = bytes_of(document)?;
        let key: Vec<String> = side.key.split('/').map(str::to_owned).collect();
        match ciphertext::select(&bytes, &key) {
            Selected::Absent => Ok(None),
            Selected::Value(value) => Ok(Some(Reading {
                record: Record {
                    value: if value.is_empty() { None } else { Some(value) },
                    fields: ResolvedFields::default(),
                },
                memory: None,
            })),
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

    fn write(
        &mut self,
        address: &str,
        _record: &Record,
        _existing: Existing,
        _memory: Option<&Secret>,
    ) -> Result<()> {
        Err(Self::no_write(address))
    }

    fn remember(&mut self, address: &str, _: &Secret, _: ResolvedFields) -> Result<()> {
        Err(Self::no_write(address))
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

impl StoreEndpoint for Ejson {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(Side::address)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the declared EJSON files")
    }
}
