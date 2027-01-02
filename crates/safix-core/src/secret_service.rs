//! The operator's Secret Service — the freedesktop.org keyring that GNOME
//! Keyring, `KeePassXC` and oo7 serve on a Linux desktop's session bus — and the
//! whole of how `sync` reaches it.
//!
//! One transport: libsecret's own command, `secret-tool`, whose interface this
//! module was written against at libsecret 0.21.7 (its `secret-tool(1)` page,
//! shipped with that release) and measured against gnome-keyring 50.0 on a
//! private session bus by `crates/safix/tests/secret_service_cli.rs`. Three
//! verbs and no others:
//!
//! - `search --all <attribute> <value>...`: every item whose attributes include
//!   the declared ones. Its standard output carries one block per item, opened
//!   by a `[<path>]` line; its standard error carries each item's
//!   `attribute.<name> = <value>` lines and, for an item in a locked
//!   collection, `Cannot get secret of a locked object`. The block count is
//!   what refuses an ambiguous address, the attribute lines are what refuses a
//!   write that would create a second item, and the locked line is what tells a
//!   locked keyring from an empty one — `lookup` alone exits 1 with nothing
//!   said in both cases.
//! - `lookup <attribute> <value>...`: the value, as its bytes on standard
//!   output; a newline is added only when standard output is a terminal, which
//!   a pipe is not.
//! - `store --label=<label> <attribute> <value>...`: the value read from
//!   standard input to end of stream, the page's own words being that a piped
//!   password "will be the contents of stdin until EOF", a newline included.
//!   An item whose attributes equal the given ones exactly is updated in place
//!   rather than duplicated (the page: "If the attributes match an already
//!   existing item, it will be updated instead of creating a new item").
//!
//! `clear` and `lock` are never run: no mode deletes an item, and locking or
//! unlocking a keyring is the operator's act.
//!
//! The label and the attributes travel the argument vector. Both are literals
//! out of the declaration, which nix evaluates into a world-readable store, so
//! they are not secrets; and the Secret Service itself publishes an item's
//! attributes and label to every client on the session bus without unlocking
//! anything. No value and no field ever travels there: this target carries no
//! field at all ([`Capabilities`] says so), and the value crosses on standard
//! input and standard output alone.
//!
//! # Addressing
//!
//! An item is named by its attributes, so a mapping declares the attribute set
//! that names its item, and an address is that set written `name=value`,
//! sorted, space-separated. `search` matches every item whose attributes
//! *include* the declared ones, so a declaration naming too few attributes can
//! match several items; that is refused rather than resolved, and the refusal
//! tells the operator to declare the attribute that tells them apart.
//!
//! # The two-way memory
//!
//! In a companion item whose only attribute is `safix-sync-state`, valued the
//! address it records the agreement for. Not an attribute on the item itself:
//! attributes are readable by any client of the session bus without unlocking,
//! and the memory is a digest of the value — kept, like every target's, where
//! only the store's own unlock reveals it. Not the item's attributes plus one
//! either: `search` matches supersets, so such a companion would make every
//! two-way address ambiguous.
//!
//! # Unlocking is the operator's
//!
//! safix never unlocks a keyring and never holds its password. A locked
//! collection is reported by `search` and refused with what the operator runs.
//! A session bus with no Secret Service on it is reported by `secret-tool` and
//! it exits, as `crates/safix/tests/secret_service_cli.rs` observes; one
//! earlier probe saw it report and not exit. So every run opens with one
//! question that names no item, bounded by [`PREFLIGHT_DEADLINE`], and a
//! failure or a service that has not answered by then refuses the run before
//! any mapping is read.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
// The same variable identity custody reads: one `secret-tool` per machine.
use crate::enroll::custody::{SECRET_TOOL_OVERRIDE, named};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The attribute a companion item carries, valued the address it remembers.
///
/// `modules/flake/safix/secret-service.nix` refuses a declaration naming it.
pub const STATE_ATTRIBUTE: &str = "safix-sync-state";

/// What secret-tool says of an item whose collection is locked.
const LOCKED: &str = "Cannot get secret of a locked object";

/// What secret-tool says when asked to store into a locked collection.
const LOCKED_COLLECTION: &str = "Cannot create an item in a locked collection";

/// What gnome-keyring says of a secret it could not decrypt in transit.
///
/// libsecret before 0.21.8, built with `GnuTLS`, now and then derives a session
/// key the service does not share
/// (<https://gitlab.gnome.org/GNOME/libsecret/-/merge_requests/170>). Nothing
/// is stored then. Each run opens a session with a key of its own, so another
/// run is the remedy.
const TRANSFER_FAILED: &str = "The secret was transferred or encrypted in an invalid way";

// libsecret's secret-tool.c, read_password_stdin: a fixed buffer, then
// a zero-length read. The provider receives only the prefix, even on success.
const STORE_LIMIT: usize = 8192;

/// How many times a value is stored before a refusal of the kind
/// [`TRANSFER_FAILED`] names, or a value that does not read back, is reported.
const STORES: usize = 4;

/// How many times an item is read for two readings to agree.
const LOOKUPS: usize = 6;

/// How long the opening question may wait for a Secret Service to answer.
///
/// A running keyring answers in milliseconds and one D-Bus starts on demand in
/// well under a second; this is the bound on a bus where nothing ever will.
pub const PREFLIGHT_DEADLINE: Duration = Duration::from_secs(10);

/// One mapping's store half, as `flake.safix.secretService.mappings.<id>`
/// declares it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    /// The attributes naming the item.
    pub attributes: BTreeMap<String, String>,
    /// The label a created or updated item carries, or none for the address.
    pub label: Option<String>,
}

/// The address a set of attributes names, as every report spells it.
#[must_use]
pub fn address_of(attributes: &BTreeMap<String, String>) -> String {
    attributes
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What one `search` found at an address.
struct Found {
    /// How many items carry the declared attributes.
    items: usize,
    /// Whether any of them is in a locked collection.
    locked: bool,
    /// The attributes of the one item, where there is exactly one.
    attributes: BTreeMap<String, String>,
    /// What the command said on standard error, for a refusal to carry.
    said: String,
}

/// The operator's Secret Service, for the length of one run.
pub struct SecretService {
    program: PathBuf,
    /// Each mapping's store half, by mapping id.
    sides: BTreeMap<String, Side>,
    /// Each declared address's attributes, by address.
    addresses: BTreeMap<String, Side>,
    /// The attributes of the item each read found, by address, for the write
    /// that follows it.
    found: std::cell::RefCell<BTreeMap<String, BTreeMap<String, String>>>,
}

impl SecretService {
    /// The declared target, with the service checked to answer.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a store half the projection
    /// does not carry in this shape, [`Error::SecretServiceUnavailable`] when
    /// `secret-tool` cannot be run and [`Error::SecretServiceUnreachable`] when
    /// it runs and cannot reach a Secret Service.
    pub fn open(declared: &StoreDeclared) -> Result<Self> {
        let mut sides = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        for mapping in &declared.mappings {
            let side: Side = mapping.side(StoreTarget::SecretService)?;
            addresses.insert(address_of(&side.attributes), side.clone());
            sides.insert(mapping.id.clone(), side);
        }
        let service = Self {
            program: named(SECRET_TOOL_OVERRIDE, "secret-tool"),
            sides,
            addresses,
            found: std::cell::RefCell::new(BTreeMap::new()),
        };
        service.preflight()?;
        Ok(service)
    }

    /// Ask the service a question that names no item, so a bus with no
    /// Secret Service on it refuses the run before any mapping is read.
    ///
    /// Bounded by [`PREFLIGHT_DEADLINE`], because a `secret-tool` that waits on
    /// D-Bus to start a service that never comes would hold the run forever.
    /// The question carries no value either way, so its standard output is
    /// discarded unread.
    fn preflight(&self) -> Result<()> {
        let arguments = vec![
            String::from("search"),
            String::from("--all"),
            String::from(STATE_ATTRIBUTE),
            String::from("safix-preflight"),
        ];
        let mut child = self
            .command(&arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .map_err(|cause| self.unavailable(cause))?;
        let reader = child.stderr.take().map(|mut stderr| {
            std::thread::spawn(move || {
                let mut said = Vec::new();
                let _ = std::io::Read::read_to_end(&mut stderr, &mut said);
                said
            })
        });
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(|cause| self.unavailable(cause))? {
                if status.success() {
                    return Ok(());
                }
                let said = reader
                    .and_then(|reader| reader.join().ok())
                    .unwrap_or_default();
                return Err(Error::SecretServiceUnreachable {
                    output: trimmed(&String::from_utf8_lossy(&said)),
                });
            }
            if started.elapsed() >= PREFLIGHT_DEADLINE {
                // The reader is left behind rather than joined: a service
                // D-Bus is still starting may hold the pipe open.
                child.kill().map_err(|cause| self.unavailable(cause))?;
                child.wait().map_err(|cause| self.unavailable(cause))?;
                return Err(Error::SecretServiceUnreachable {
                    output: format!(
                        "(nothing: no Secret Service answered within {} seconds, and safix \
                         stopped waiting for D-Bus to start one)",
                        PREFLIGHT_DEADLINE.as_secs()
                    ),
                });
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Every item carrying the attributes, counted, with the one item's own
    /// attributes when there is exactly one.
    fn search(&self, address: &str, attributes: &BTreeMap<String, String>) -> Result<Found> {
        let mut arguments = vec![String::from("search"), String::from("--all")];
        arguments.extend(pairs(attributes));
        let finished = self.run(&arguments)?;
        // The value of every matching unlocked item is in here, so the buffer
        // goes away zeroed; only the block openers are read out of it.
        let listing = Zeroizing::new(finished.stdout);
        let said = String::from_utf8_lossy(&finished.stderr).into_owned();
        if !finished.status.success() {
            return Err(Error::SecretServiceCommandFailed {
                address: address.to_owned(),
                arguments: arguments.join(" "),
                output: trimmed(&said),
            });
        }
        let items = blocks(&listing);
        let mut held = BTreeMap::new();
        if items == 1 {
            for line in said.lines() {
                if let Some((name, value)) = line
                    .strip_prefix("attribute.")
                    .and_then(|rest| rest.split_once(" = "))
                {
                    held.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        Ok(Found {
            items,
            locked: said.contains(LOCKED),
            attributes: held,
            said,
        })
    }

    /// The value of the one item carrying the attributes, once two readings
    /// of it agree.
    ///
    /// With the key [`TRANSFER_FAILED`] describes, `lookup` prints nothing and
    /// exits 1 for an item that exists. libsecret notices only by the padding,
    /// so a secret decrypted wrongly can also pass for a value. Two runs share
    /// no session key, so a value both print is the item's.
    fn lookup(&self, address: &str, attributes: &BTreeMap<String, String>) -> Result<Secret> {
        let mut previous: Option<Secret> = None;
        let mut silent = None;
        for _ in 0..LOOKUPS {
            match self.lookup_once(address, attributes) {
                Ok(value) => {
                    if previous.as_ref().is_some_and(|held| held.equals(&value)) {
                        return Ok(value);
                    }
                    previous = Some(value);
                }
                Err(Error::SecretServiceCommandFailed {
                    address,
                    arguments,
                    output,
                }) if output.is_empty() => {
                    silent = Some(Error::SecretServiceCommandFailed {
                        address,
                        arguments,
                        output,
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Err(silent.unwrap_or_else(|| Error::SecretServiceCommandFailed {
            address: address.to_owned(),
            arguments: format!("lookup {}", pairs(attributes).join(" ")),
            output: format!("(nothing: no two of {LOOKUPS} readings of the item agreed)"),
        }))
    }

    /// One `lookup`, as it answered.
    fn lookup_once(&self, address: &str, attributes: &BTreeMap<String, String>) -> Result<Secret> {
        let mut arguments = vec![String::from("lookup")];
        arguments.extend(pairs(attributes));
        let mut child = self
            .command(&arguments)
            .stdin(Stdio::null())
            .spawn()
            .map_err(|cause| self.unavailable(cause))?;
        let value = match child.stdout.take() {
            Some(mut stdout) => Secret::read_from(&mut stdout)?,
            None => Secret::empty(),
        };
        let finished = child
            .wait_with_output()
            .map_err(|cause| self.unavailable(cause))?;
        if !finished.status.success() {
            return Err(Error::SecretServiceCommandFailed {
                address: address.to_owned(),
                arguments: arguments.join(" "),
                output: trimmed(&String::from_utf8_lossy(&finished.stderr)),
            });
        }
        Ok(value)
    }

    fn check_attributes(&self, address: &str) -> Result<()> {
        let side = self.declared(address)?;
        let held = self
            .found
            .borrow()
            .get(address)
            .cloned()
            .unwrap_or_default();
        let extra: Vec<String> = held
            .keys()
            .filter(|name| !side.attributes.contains_key(*name))
            .cloned()
            .collect();
        if !extra.is_empty() {
            return Err(Error::SecretServiceNotExact {
                address: address.to_owned(),
                extra,
            });
        }
        Ok(())
    }

    fn check_secret(&self, address: &str, value: &Secret) -> Result<()> {
        if value.len() > STORE_LIMIT || value.is_empty() || !value.is_utf8() || value.contains_nul()
        {
            return Err(Error::StoreWriteRefused {
                target: self.target(),
                address: address.to_owned(),
                reason: format!(
                    "secret-tool needs non-empty UTF-8 without NUL, at most {STORE_LIMIT} bytes; the input is {} bytes",
                    value.len(),
                ),
                remedy: String::from(
                    "Use a shorter text value or choose a store that carries these bytes.",
                ),
            });
        }
        Ok(())
    }

    /// Store one value under the attributes and read it back, again where the
    /// transfer failed.
    ///
    /// Storing twice is storing once: an item whose attributes equal the given
    /// ones is updated in place.
    fn store(
        &self,
        address: &str,
        label: &str,
        attributes: &BTreeMap<String, String>,
        value: &Secret,
    ) -> Result<()> {
        self.check_secret(address, value)?;
        for _ in 1..STORES {
            match self.store_once(address, label, attributes, value) {
                Err(Error::SecretServiceCommandFailed { output, .. })
                    if output.contains(TRANSFER_FAILED) => {}
                Err(Error::StoreWriteNotHeld { .. }) => {}
                settled => return settled,
            }
        }
        self.store_once(address, label, attributes, value)
    }

    /// One `store`, on standard input, read back.
    fn store_once(
        &self,
        address: &str,
        label: &str,
        attributes: &BTreeMap<String, String>,
        value: &Secret,
    ) -> Result<()> {
        let mut arguments = vec![String::from("store"), format!("--label={label}")];
        arguments.extend(pairs(attributes));
        let mut child = self
            .command(&arguments)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|cause| self.unavailable(cause))?;
        {
            let Some(mut stdin) = child.stdin.take() else {
                return Err(Error::SecretServiceCommandFailed {
                    address: address.to_owned(),
                    arguments: arguments.join(" "),
                    output: String::from(
                        "secret-tool was started without the pipe its value travels",
                    ),
                });
            };
            value
                .write_to(&mut stdin)
                .and_then(|()| stdin.flush())
                .map_err(|cause| Error::SecretRead { cause })?;
        }
        let finished = child
            .wait_with_output()
            .map_err(|cause| self.unavailable(cause))?;
        if !finished.status.success() {
            let said = trimmed(&String::from_utf8_lossy(&finished.stderr));
            if said.contains(LOCKED_COLLECTION) {
                return Err(Error::SecretServiceLocked {
                    address: address.to_owned(),
                    unlock: unlock_command(attributes),
                    output: said,
                });
            }
            return Err(Error::SecretServiceCommandFailed {
                address: address.to_owned(),
                arguments: arguments.join(" "),
                output: said,
            });
        }
        if !self.lookup(address, attributes)?.equals(value) {
            return Err(Error::StoreWriteNotHeld {
                target: StoreTarget::SecretService.word(),
                address: address.to_owned(),
            });
        }
        Ok(())
    }

    fn run(&self, arguments: &[String]) -> Result<std::process::Output> {
        self.command(arguments)
            .stdin(Stdio::null())
            .output()
            .map_err(|cause| self.unavailable(cause))
    }

    /// One invocation. Nothing is added to the environment: the session bus
    /// `secret-tool` reaches is the one the operator's own session names.
    fn command(&self, arguments: &[String]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn unavailable(&self, cause: std::io::Error) -> Error {
        Error::SecretServiceUnavailable {
            program: self.program.display().to_string(),
            cause,
        }
    }

    fn declared(&self, address: &str) -> Result<&Side> {
        self.addresses
            .get(address)
            .ok_or_else(|| Error::SecretServiceCommandFailed {
                address: address.to_owned(),
                arguments: String::new(),
                output: String::from("no mapping declares this address"),
            })
    }
}

/// The attribute pairs as `secret-tool` takes them: name, then value.
fn pairs(attributes: &BTreeMap<String, String>) -> Vec<String> {
    attributes
        .iter()
        .flat_map(|(name, value)| [name.clone(), value.clone()])
        .collect()
}

/// The command that asks the operator's keyring to unlock the collection
/// holding the attributes' item, prompting through the desktop.
fn unlock_command(attributes: &BTreeMap<String, String>) -> String {
    format!(
        "secret-tool search --unlock {}",
        pairs(attributes).join(" ")
    )
}

/// The attributes of the companion item remembering one address's agreement.
fn companion(address: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(String::from(STATE_ATTRIBUTE), address.to_owned())])
}

/// How many item blocks a `search` listing opens.
///
/// A block opens with a line `[<path>]` immediately followed by a `label = `
/// line. Counted over bytes, because the listing carries values, and a value
/// is arbitrary bytes. A value whose own lines spell exactly that pair counts
/// as one more item, which refuses the mapping as ambiguous: the safe
/// direction, and only reachable by a value written to imitate the listing.
fn blocks(listing: &[u8]) -> usize {
    let lines: Vec<&[u8]> = listing.split(|byte| *byte == b'\n').collect();
    lines
        .windows(2)
        .filter(|pair| {
            let (Some(head), Some(next)) = (pair.first(), pair.get(1)) else {
                return false;
            };
            head.starts_with(b"[/") && head.ends_with(b"]") && next.starts_with(b"label = ")
        })
        .count()
}

fn trimmed(complaint: &str) -> String {
    complaint.trim_end_matches('\n').to_owned()
}

impl Endpoint for SecretService {
    fn target(&self) -> &'static str {
        StoreTarget::SecretService.word()
    }

    /// No field: an item is a label, attributes and a secret, and every
    /// attribute is readable without unlocking, so none may carry a field
    /// sourced from a secret. `multiline` because `store` reads to end of
    /// stream.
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
        let side = self.declared(address)?;
        let found = self.search(address, &side.attributes)?;
        if found.locked {
            return Err(Error::SecretServiceLocked {
                address: address.to_owned(),
                unlock: unlock_command(&side.attributes),
                output: trimmed(&found.said),
            });
        }
        match found.items {
            0 => Ok(None),
            1 => {
                self.found
                    .borrow_mut()
                    .insert(address.to_owned(), found.attributes);
                let value = self.lookup(address, &side.attributes)?;
                Ok(Some(Reading {
                    record: Record {
                        value: if value.is_empty() { None } else { Some(value) },
                        fields: ResolvedFields::default(),
                    },
                    memory: None,
                }))
            }
            items => Err(Error::SecretServiceAmbiguous {
                address: address.to_owned(),
                items,
            }),
        }
    }

    fn recheck(
        &self,
        address: &str,
        existing: Existing,
        value: Option<&Secret>,
        fields: &ResolvedFields,
    ) -> Result<()> {
        crate::endpoint::unchanged(self, address, existing, value, fields)
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        let value = record.value.as_ref().ok_or(Error::NoValueRead)?;
        self.check_attributes(address)?;
        self.check_secret(address, value)
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        let attributes = companion(address);
        let found = self.search(address, &attributes).ok()?;
        if found.locked || found.items != 1 {
            return None;
        }
        self.lookup(address, &attributes).ok()
    }

    /// The value, then the memory in its companion item.
    ///
    /// Over an existing item, only when that item's attributes are exactly the
    /// declared ones: `store` updates an item whose attributes equal the given
    /// set and creates a new one otherwise, so writing over an item carrying
    /// more would leave it untouched beside a second item — two items at one
    /// address, and the next run ambiguous.
    fn write(
        &mut self,
        address: &str,
        record: &Record,
        existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = &record.value else {
            return Err(Error::NoValueRead);
        };
        let side = self.declared(address)?.clone();
        if existing == Existing::Present {
            self.check_attributes(address)?;
        }
        let label = side.label.clone().unwrap_or_else(|| address.to_owned());
        self.store(address, &label, &side.attributes, value)?;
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
        let label = format!("safix two-way agreement for {address}");
        self.store(address, &label, &companion(address), memory)
    }

    /// Nothing: no attribute namespace is safix's in somebody's keyring, so
    /// there is no set of items a lingering report could be drawn from.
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
        Error::SecretServiceItemAbsent {
            mapping: mapping.to_owned(),
            address: address.to_owned(),
            mode,
            empty: existing == Existing::Present,
        }
    }

    fn refuses(&self, error: &Error) -> bool {
        matches!(
            error,
            Error::SecretServiceLocked { .. } | Error::SecretServiceAmbiguous { .. }
        )
    }

    fn failed(&self, address: &str, output: String) -> Error {
        Error::SecretServiceCommandFailed {
            address: address.to_owned(),
            arguments: String::from("<the safix write path>"),
            output,
        }
    }
}

impl StoreEndpoint for SecretService {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(|side| address_of(&side.attributes))
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        String::from("the session's Secret Service")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn an_address_is_the_sorted_attribute_pairs() {
        let attributes = BTreeMap::from([
            (String::from("service"), String::from("grafana")),
            (String::from("account"), String::from("alice")),
        ]);
        assert_eq!(address_of(&attributes), "account=alice service=grafana");
        assert_eq!(
            pairs(&attributes),
            ["account", "alice", "service", "grafana"]
        );
    }

    #[test]
    fn blocks_count_item_openers_and_not_value_lines() {
        let listing = b"[/1]\nlabel = a\nsecret = x\n[/9]\nnot a label\ncreated = 1\n[/2]\nlabel = b\nsecret = \n";
        assert_eq!(blocks(listing), 2);
        assert_eq!(blocks(b""), 0);
    }

    #[test]
    fn the_companion_carries_only_the_state_attribute() {
        let attributes = companion("account=alice service=grafana");
        assert_eq!(attributes.len(), 1);
        assert_eq!(
            attributes.get(STATE_ATTRIBUTE).map(String::as_str),
            Some("account=alice service=grafana")
        );
    }
}
