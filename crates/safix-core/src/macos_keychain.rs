//! Generic password items in one macOS keychain, through `security`.
//!
//! # The private way in
//!
//! `security add-generic-password` takes the password as an argument or, with
//! `-w` last, from a prompt it reads off the terminal. Neither serves safix. The
//! channel security(1) documents beside them is `security -i`, which reads
//! whole commands from standard input: the process's argument vector is `-i`
//! alone, and `-X` takes the password as hexadecimal, so no byte of it meets the
//! command line's quoting. Two properties of that mode, read in Apple's source,
//! are honoured here:
//!
//! - a command longer than its 4096-byte buffer is cut and the rest run as
//!   another command, so a value whose command would not fit is refused;
//! - `add-generic-password -U` finds the item to update by its label as well as
//!   its service and account, and falls back to adding one, which fails as a
//!   duplicate. safix says so and names the mapping's `label`.
//!
//! # Reading
//!
//! `security find-generic-password -g` prints `password: "…"` for printable
//! text and `password: 0x…` in hexadecimal for anything else, so what it prints
//! says which it is. `-w` prints hexadecimal with no mark, and is not used.
//!
//! An item is addressed by service and account inside one declared keychain
//! file, where the pair is unique. Without the file `security` would search
//! every keychain of the session and answer with the first match.
//!
//! `lock-keychain`, `unlock-keychain`, `delete-generic-password` and
//! `set-generic-password-partition-list` are never run.
//!
//! # Fidelity
//!
//! Written from security(1) (dated January 17, 2024) and the tool's source in
//! Apple's Security-61901.120.67, the version macos-265 of Apple's published
//! sources names. No test of this repository runs the real command.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::foreign;
use crate::secret::Secret;
use crate::target_report::{
    StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, bytes_of, said,
};
use crate::workspace::Workspace;

/// The variable naming the `security` to run.
pub const SECURITY_OVERRIDE: &str = "SAFIX_SECURITY";

/// What follows a service in the service of the item remembering a two-way
/// agreement. `modules/flake/safix/macos-keychain.nix` refuses a declaration
/// naming one.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

const TARGET: &str = StoreTarget::MacosKeychain.word();

/// The command where the operator named none: the system's own, by its path, so
/// another `security` earlier in the search path is never handed a value.
const SYSTEM: &str = "/usr/bin/security";

/// `errSecItemNotFound` (-25300), as an exit status keeps it.
const NOT_FOUND: i32 = 44;

/// `errSecDuplicateItem` (-25299), as interactive mode reports it.
const DUPLICATE: &str = "returned 45";

/// The longest command interactive mode reads whole, its newline aside.
const LONGEST: usize = 4094;

/// The target's settings, as `flake.safix.macosKeychain` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The keychain file.
    keychain: String,
}

/// One mapping's store half.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    service: String,
    account: String,
    /// The item's label, or none for the service, which is what `security`
    /// labels an item by.
    label: Option<String>,
}

impl Side {
    fn address(&self) -> String {
        format!("service={} account={}", self.service, self.account)
    }

    fn companion(&self) -> Self {
        Self {
            service: format!("{}{STATE_SUFFIX}", self.service),
            account: self.account.clone(),
            label: None,
        }
    }
}

/// The declared keychain, for the length of one run.
pub struct MacosKeychain {
    program: PathBuf,
    keychain: PathBuf,
    sides: BTreeMap<String, Side>,
    addresses: BTreeMap<String, Side>,
}

impl MacosKeychain {
    /// The declared keychain, checked to be a file.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a declaration the projection
    /// does not carry in this shape, and [`Error::StoreUnusable`] when the
    /// keychain is not there.
    pub fn open(workspace: &Workspace, declared: &StoreDeclared) -> Result<Self> {
        let settings: Settings = declared.settings(StoreTarget::MacosKeychain)?;
        let keychain = foreign::locate(workspace, &settings.keychain);
        if !keychain.is_file() {
            return Err(Error::StoreUnusable {
                target: TARGET,
                place: keychain.display().to_string(),
                reason: String::from("there is no keychain file there"),
                remedy: String::from(
                    "Correct flake.safix.macosKeychain.keychain; security list-keychains prints \
                     the ones you have. safix never creates a keychain.",
                ),
            });
        }
        let mut sides = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        for mapping in &declared.mappings {
            let side: Side = mapping.side(StoreTarget::MacosKeychain)?;
            addresses.insert(side.address(), side.clone());
            sides.insert(mapping.id.clone(), side);
        }
        Ok(Self {
            program: named(SECURITY_OVERRIDE, SYSTEM),
            keychain,
            sides,
            addresses,
        })
    }

    fn declared(&self, address: &str) -> Result<&Side> {
        self.addresses
            .get(address)
            .ok_or_else(|| Error::StoreDeclarationUnreadable {
                option: StoreTarget::MacosKeychain.option(),
                mapping: None,
                cause: format!("no mapping declares {address}"),
            })
    }

    fn run(&self, arguments: &[&str], body: Option<&[u8]>) -> Result<Output> {
        let mut command = Command::new(&self.program);
        command.args(arguments);
        if body.is_none() {
            command.arg(&self.keychain);
        }
        crate::target_report::run(TARGET, SECURITY_OVERRIDE, &mut command, body)
    }

    /// The password one item holds, or none where the keychain has no such item.
    fn value(&self, side: &Side) -> Result<Option<Secret>> {
        let mut finished = self.run(
            &[
                "find-generic-password",
                "-a",
                &side.account,
                "-s",
                &side.service,
                "-g",
            ],
            None,
        )?;
        if finished.status.code() == Some(NOT_FOUND) {
            return Ok(None);
        }
        let unusable = |reason: String| Error::StoreUnusable {
            target: TARGET,
            place: side.address(),
            reason,
            remedy: format!(
                "Run security unlock-keychain {} in the session safix runs in, and allow the \
                 access if macOS asks. safix never unlocks a keychain.",
                self.keychain.display()
            ),
        };
        if !finished.status.success() {
            return Err(unusable(format!(
                "the item could not be read ({})",
                said(&finished)
            )));
        }
        let shown = Zeroizing::new(std::mem::take(&mut finished.stderr));
        let password = password_in(&shown).ok_or_else(|| {
            unusable(String::from(
                "security answered without a password line safix knows",
            ))
        })?;
        Secret::read_from(&mut password.as_slice()).map(Some)
    }

    /// Write one item and read it back.
    fn put(&self, side: &Side, value: &Secret) -> Result<()> {
        let refused = |reason: &str, remedy: &str| Error::StoreWriteRefused {
            target: TARGET,
            address: side.address(),
            reason: reason.to_owned(),
            remedy: remedy.to_owned(),
        };
        if value.is_empty() {
            return Err(refused(
                "an empty password has no hexadecimal form security accepts",
                "Give the entry a value, or remove the mapping.",
            ));
        }
        let command = add_command(side, &self.keychain, value)?;
        if command.len() > LONGEST.saturating_add(1) {
            return Err(refused(
                "security reads a command of at most 4094 bytes on standard input, the value \
                 taking two for each of its own",
                "Keep a value of more than about 1900 bytes in another store.",
            ));
        }
        let finished = self.run(&["-i"], Some(&command))?;
        let said = said(&finished);
        if said.contains(DUPLICATE) {
            return Err(refused(
                "an item with this service and account is there under another label, and \
                 security updates an item only by its label too",
                "Declare the item's label as the mapping's macosKeychain.label; Keychain Access \
                 shows it as the item's name.",
            ));
        }
        if !finished.status.success() || said.contains("returned ") {
            return Err(Error::StoreToolFailed {
                target: TARGET,
                address: side.address(),
                command: String::from("security -i"),
                output: said,
            });
        }
        if self.value(side)?.is_some_and(|held| held.equals(value)) {
            Ok(())
        } else {
            Err(Error::StoreWriteNotHeld {
                target: TARGET,
                address: side.address(),
            })
        }
    }
}

/// The one command interactive mode is handed, its closing newline included.
fn add_command(side: &Side, keychain: &Path, value: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = bytes_of(value)?;
    let opening = format!(
        "add-generic-password -U -a {} -s {} -l {} -X ",
        quoted(&side.account),
        quoted(&side.service),
        quoted(side.label.as_deref().unwrap_or(&side.service)),
    );
    let closing = format!(" {}\n", quoted(&keychain.display().to_string()));
    let mut command = Zeroizing::new(Vec::with_capacity(
        opening
            .len()
            .saturating_add(bytes.len().saturating_mul(2))
            .saturating_add(closing.len()),
    ));
    command.extend_from_slice(opening.as_bytes());
    for byte in bytes.iter() {
        for digit in [byte >> 4, byte & 15] {
            command.push(if digit < 10 {
                b'0'.saturating_add(digit)
            } else {
                b'a'.saturating_add(digit.saturating_sub(10))
            });
        }
    }
    command.extend_from_slice(closing.as_bytes());
    Ok(command)
}

/// One argument as interactive mode reads it back: in double quotes, where a
/// backslash keeps the byte after it.
fn quoted(argument: &str) -> String {
    format!(
        "\"{}\"",
        argument.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// The password in what `find-generic-password -g` printed.
pub(crate) fn password_in(shown: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let line = shown
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"password: "))?;
    if let Some(hex) = line.strip_prefix(b"0x") {
        let digits = hex.split(|byte| *byte == b' ').next().unwrap_or_default();
        let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
        for pair in digits.chunks(2) {
            let [high, low] = pair else { return None };
            bytes.push(digit(*high)?.checked_mul(16)?.checked_add(digit(*low)?)?);
        }
        return Some(bytes);
    }
    if line.is_empty() {
        return Some(Zeroizing::new(Vec::new()));
    }
    let text = line.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    Some(Zeroizing::new(text.to_vec()))
}

fn digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

impl Endpoint for MacosKeychain {
    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: the account is part of the address, and every other attribute
    /// belongs to whoever made the item.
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
        let value = self.value(self.declared(address)?)?;
        Ok(value.map(|value| Reading {
            record: Record {
                value: if value.is_empty() { None } else { Some(value) },
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    /// `security` answers "not found" for a keychain file it could not open.
    fn vouch(&self, _address: &str, found: bool) -> Result<()> {
        if found {
            return Ok(());
        }
        std::fs::File::open(&self.keychain)
            .map(drop)
            .map_err(|cause| Error::StoreUnusable {
                target: TARGET,
                place: self.keychain.display().to_string(),
                reason: format!("the keychain file could not be opened: {cause}"),
                remedy: String::from("Let the account safix runs as read the keychain file."),
            })
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        self.value(&self.declared(address).ok()?.companion()).ok()?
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
        self.put(self.declared(address)?, value)?;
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
        self.put(&self.declared(address)?.companion(), memory)
    }

    /// Nothing: a keychain is shared, and every other item in it is an
    /// application's or the person's.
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

impl StoreEndpoint for MacosKeychain {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(Side::address)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        self.keychain.display().to_string()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Side, add_command, password_in};
    use crate::secret::Secret;
    use std::path::Path;

    /// The three forms Apple's `print_buffer` writes, a quote inside text and
    /// text that reads like the hexadecimal form among them.
    #[test]
    fn a_printed_password_is_read_in_every_form() {
        for (shown, expected) in [
            (&b"password: \"plain\"\n"[..], &b"plain"[..]),
            (b"password: \"say \"hi\"\"\n", b"say \"hi\""),
            (b"password: \"0x41\"\n", b"0x41"),
            (b"password: 0x610A62  \"a\\012b\"\n", b"a\nb"),
            (b"password: 0x0A \n", b"\n"),
            (b"password: \n", b""),
        ] {
            assert_eq!(password_in(shown).unwrap().as_slice(), expected);
        }
        assert!(password_in(b"password: 0x6").is_none());
        assert!(password_in(b"keychain: x\n").is_none());
    }

    /// An attribute carrying a quote and a backslash stays one argument.
    #[test]
    fn attributes_are_quoted_for_interactive_mode() {
        let side = Side {
            service: String::from("a \"b\" \\c"),
            account: String::from("me"),
            label: None,
        };
        let value = Secret::read_from(&mut b"\x00\xffz".as_slice()).unwrap();
        let command = add_command(&side, Path::new("/k c"), &value).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&command),
            "add-generic-password -U -a \"me\" -s \"a \\\"b\\\" \\\\c\" \
             -l \"a \\\"b\\\" \\\\c\" -X 00ff7a \"/k c\"\n"
        );
    }
}
