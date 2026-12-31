//! The card's PIV access: enumerated, probed, and provisioned.
//!
//! This module is a set of argument vectors and a driver that runs them. The
//! vectors are built by functions that take no card and touch no reader, which is
//! what lets every construction below be asserted without one — the card is
//! present in exactly one place, [`Ykman`], and every claim about *what is said to
//! it* is a claim about a `Vec<String>`.
//!
//! # No generated credential reaches an argument vector
//!
//! `ykman piv access` takes each credential as an option and prompts for it when
//! the option is omitted, so the options are omitted and the prompts are answered
//! on a pseudo-terminal — see [`pty`]. An argument vector is readable
//! by every process on the machine, which for a PIN is the difference between a
//! credential and a published one, and there is no version of "the flag is
//! convenient" that survives that.
//!
//! Three strings do travel as options, and none is a credential. The serial
//! selects a card and is public. And the *current* PIN, PUK and management key
//! of a factory-fresh card are the values Yubico documents and every card ships
//! with, identical everywhere, granting nothing to whoever reads them —
//! supplying those as options is what leaves each remaining prompt asking for
//! one value, which is what makes the pseudo-terminal drive sound rather than a
//! guess at prompt boundaries. Each is supplied only to a card whose own report
//! says that default is the one in force, so none is ever a guess that spends
//! a retry.
//!
//! # What is never issued
//!
//! Any OTP command. The two applets are disjoint and safix drives one of them;
//! the other holds the challenge-response secret a password database is opened
//! by, and programming that slot ends the database. [`every_argument_vector`]
//! exists so that "no code path issues an OTP command" is a test rather than a
//! promise, and so is "no construction carries anything but public words".
//!
//! # Why [`Credentials`] is not a [`Secret`]
//!
//! Because the custody record is a function of both halves, and [`Secret`] has no
//! accessor to compute one from — that absence is the whole of its discipline.
//! So this type holds the two values and hands out [`Secret`]s: one per half for
//! the prompts, and one for the record. It has no accessor of its own, and the
//! traits that would amount to one are absent under the same compiled assertions
//! [`Secret`] carries.
//!
//! # Couplings to ykman's own wording
//!
//! The state report and the reader refusal read sentences `ykman` writes, as
//! substrings, for the reason [`clan`](crate::clan)'s outcome lines are matched
//! the same way: the question has no exit status of its own, and the alternative
//! is treating a distinguishable outcome as a generic failure. Each is a named
//! constant so the coupling is one line rather than a scattered idiom. The
//! sentences are the ones `ykman` 5.9.2 prints from `ykman/piv.py`'s
//! `get_piv_info`, which is the version the packaged command and this
//! repository's nixpkgs both carry; the three default-value warnings come from
//! the card's own metadata, which firmware before 5.3 does not have, so such a
//! card reports no default and is never provisioned.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::probe::{DebugFallback as _, DisplayFallback as _, Implements, SerializeFallback as _};
use crate::progress::Progress;
use crate::secret::Secret;

use super::pty;

/// The environment variable that replaces the program, for checks.
///
/// Mirrors `SAFIX_SOPS` and `SAFIX_CLAN`. Every check that drives enrollment
/// drives a stub through this, because the alternative is a check that talks to
/// whatever card is plugged into the machine running it.
pub const PROGRAM_OVERRIDE: &str = "SAFIX_YKMAN";

/// The PIN every `YubiKey` leaves the factory with.
pub const FACTORY_PIN: &str = "123456";

/// The PUK every `YubiKey` leaves the factory with.
pub const FACTORY_PUK: &str = "12345678";

/// The management key every `YubiKey` leaves the factory with, in hex.
pub const FACTORY_MANAGEMENT_KEY: &str = "010203040506070801020304050607080102030405060708";

/// What `ykman piv info` writes when the card's own metadata says its PIN is the
/// factory one.
const DEFAULT_PIN: &str = "WARNING: Using default PIN!";

/// The same for the PUK.
const DEFAULT_PUK: &str = "WARNING: Using default PUK!";

/// The same for the management key.
const DEFAULT_MANAGEMENT_KEY: &str = "WARNING: Using default Management key!";

/// What `ykman piv info` writes about a management key held on the card under
/// the PIN, which is what provisioning leaves behind.
const MANAGEMENT_KEY_PROTECTED: &str = "Management key is stored on the YubiKey, protected by PIN.";

/// How `ykman piv info` heads one retired slot holding a key or a certificate:
/// `Slot 82 (RETIRED1):`, the number in hex and the name after it.
const RETIRED_SLOT: &str = "(RETIRED";

/// What `ykman` says when the smartcard service is not there to talk to.
///
/// Matched case-insensitively as a substring. The refusal it produces names
/// `services.pcscd.enable`, which is the remedy `ykman`'s own message does not
/// know about.
const NO_SMARTCARD_SERVICE: &str = "pcsc";

/// The alphabet a generated PIN and PUK are drawn from.
///
/// Digits alone. A PIV PIN is entered on whatever keypad the card is presented
/// to, and the readers this fleet has are numeric.
const DIGITS: &[u8] = b"0123456789";

/// How long a generated PIN and PUK are.
///
/// Eight, which is the maximum PIV allows and the maximum the generator's own
/// prompt accepts (`age-plugin-yubikey` requires six to eight characters). The
/// maximum rather than the minimum because nothing here has to be typed by hand.
const CREDENTIAL_LENGTH: usize = 8;

/// The first byte value that would bias the digit it maps to.
///
/// Two hundred and fifty is twenty-five whole runs of ten, so every byte below
/// it maps to a digit with equal probability and every byte at or above it is
/// drawn again.
const UNBIASED_CEILING: u8 = 250;

/// Where entropy comes from.
///
/// The kernel, read as a stream, rather than a generator seeded in this process:
/// a PIN is a credential and the fleet's own rule for those is that they come
/// from the kernel's pool.
const ENTROPY_SOURCE: &str = "/dev/urandom";

/// The PIN and, when safix generated it, the PUK for one card.
///
/// Not a [`Secret`], deliberately, and the module documentation says why: the
/// custody record is a function of both halves and [`Secret`] has no accessor to
/// compute one from. Everything this hands out is a [`Secret`], and every one of
/// them leaves down a pipe or a pseudo-terminal.
///
/// The absent traits below are the same ones [`Secret`] asserts the absence of,
/// and they are asserted the same way: a `Debug` derived here would print a PIN
/// through a field.
pub struct Credentials {
    pin: Zeroizing<String>,
    puk: Option<Zeroizing<String>>,
}

const _: () = assert!(
    !Implements::<Credentials>::DEBUG,
    "Credentials must not implement Debug"
);
const _: () = assert!(
    !Implements::<Credentials>::DISPLAY,
    "Credentials must not implement Display"
);
const _: () = assert!(
    !Implements::<Credentials>::SERIALIZE,
    "Credentials must not implement serde::Serialize"
);

impl Credentials {
    /// A fresh PIN and a distinct fresh PUK, both from the kernel's pool.
    ///
    /// Distinct because the generator's own factory-default flow collapses them
    /// into one, which is the flow safix pre-empts: a PUK equal to the PIN means
    /// the PIN's own unblock path is the PIN.
    ///
    /// # Errors
    ///
    /// [`Error::EntropyUnreadable`] when the kernel's pool cannot be read.
    pub fn generate() -> Result<Self> {
        let pin = digits(CREDENTIAL_LENGTH)?;
        let mut puk = digits(CREDENTIAL_LENGTH)?;
        while *puk == *pin {
            puk = digits(CREDENTIAL_LENGTH)?;
        }
        Ok(Self {
            pin,
            puk: Some(puk),
        })
    }

    /// The PIN as a value that can only leave down a pipe.
    ///
    /// What `ykman`'s prompt and the generator's prompt are answered with, and
    /// what the password store receives.
    ///
    /// # Errors
    ///
    /// [`Error::SecretRead`] when the in-memory copy cannot be read, which a
    /// slice cannot fail at.
    pub fn pin_secret(&self) -> Result<Secret> {
        Secret::read_from(&mut self.pin.as_bytes())
    }

    /// The PUK as a value that can only leave down a pipe, when there is one.
    ///
    /// # Errors
    ///
    /// [`Error::SecretRead`] when the in-memory copy cannot be read.
    pub fn puk_secret(&self) -> Result<Option<Secret>> {
        match &self.puk {
            Some(puk) => Ok(Some(Secret::read_from(&mut puk.as_bytes())?)),
            None => Ok(None),
        }
    }

    /// Both halves as one value, in the shape a custody entry holds them.
    ///
    /// Two labelled lines rather than a structure, because every reader of this is
    /// a person looking at one entry of a password store or one key of a safix
    /// secret. No trailing newline, which is the convention every value this
    /// package stores follows: a value is stored exactly as it was given.
    ///
    /// # Errors
    ///
    /// [`Error::SecretRead`] when the in-memory copy cannot be read.
    pub fn record(&self) -> Result<Secret> {
        let mut text = Zeroizing::new(format!("PIN={}", self.pin.as_str()));
        if let Some(puk) = &self.puk {
            text.push_str("\nPUK=");
            text.push_str(puk);
        }
        Secret::read_from(&mut text.as_bytes())
    }

    /// The record custody holds for this card, saying how far the card has
    /// taken these credentials.
    ///
    /// The two labelled credential lines a reader already knows, then two lines
    /// of state: `STATE=pending` until the card holds both, then
    /// `STATE=current`, and `APPLIED=` naming what the card is known to have
    /// taken. A credential `APPLIED` does not name is the factory value or this
    /// one — the run may have stopped after the card took it and before this
    /// was written — and both of those are known, which is what makes a pending
    /// record enough to use or reset the card with.
    ///
    /// # Errors
    ///
    /// [`Error::SecretRead`] when the in-memory copy cannot be read.
    pub fn custody_record(&self, applied: Applied) -> Result<Secret> {
        let mut text = Zeroizing::new(format!("PIN={}", self.pin.as_str()));
        if let Some(puk) = &self.puk {
            text.push_str("\nPUK=");
            text.push_str(puk);
        }
        text.push_str(if applied.complete() {
            "\nSTATE=current"
        } else {
            "\nSTATE=pending"
        });
        text.push_str("\nAPPLIED=");
        let names: Vec<&str> = [(applied.puk, "puk"), (applied.pin, "pin")]
            .into_iter()
            .filter_map(|(done, name)| done.then_some(name))
            .collect();
        text.push_str(&names.join(" "));
        if let Some(slot) = applied.generating {
            text.push_str("\nGENERATING=");
            text.push_str(&slot.to_string());
        }
        Secret::read_from(&mut text.as_bytes())
    }

    /// The credentials a custody record holds, and how far the card took them.
    ///
    /// A record with no `STATE` line is one written before records carried
    /// state, when a record was written only once the card held both values,
    /// so it reads as current. `None` when there is no PIN line at all.
    #[must_use]
    pub fn from_custody_record(bytes: &[u8]) -> Option<(Self, Applied)> {
        let text = Zeroizing::new(String::from_utf8(bytes.to_vec()).ok()?);
        let mut pin = None;
        let mut puk = None;
        let mut state = None;
        let mut applied = None;
        let mut generating = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("PIN=") {
                pin = Some(Zeroizing::new(value.to_owned()));
            } else if let Some(value) = line.strip_prefix("PUK=") {
                puk = Some(Zeroizing::new(value.to_owned()));
            } else if let Some(value) = line.strip_prefix("STATE=") {
                state = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("APPLIED=") {
                applied = Some(
                    value
                        .split_whitespace()
                        .map(str::to_owned)
                        .collect::<Vec<_>>(),
                );
            } else if let Some(value) = line.strip_prefix("GENERATING=") {
                generating = Some(value.parse::<u8>().ok()?);
            } else {
                return None;
            }
        }
        let mut applied = match (state.as_deref(), applied) {
            (None | Some("current"), _) => Applied {
                puk: true,
                pin: true,
                generating: None,
            },
            (Some("pending"), names) => {
                let names = names.unwrap_or_default();
                if names
                    .iter()
                    .any(|name| !matches!(name.as_str(), "puk" | "pin"))
                {
                    return None;
                }
                Applied {
                    puk: names.iter().any(|name| name == "puk"),
                    pin: names.iter().any(|name| name == "pin"),
                    generating: None,
                }
            }
            (Some(_), _) => return None,
        };
        applied.generating = generating;
        Some((Self { pin: pin?, puk }, applied))
    }
}

/// Which of a record's credentials the card is known to have taken, and the
/// slot an identity generation was started in and not yet recorded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// The PUK is the record's.
    pub puk: bool,
    /// The PIN is the record's.
    pub pin: bool,
    /// The retired slot the plugin was asked to generate in, written before
    /// it runs and cleared once the identity block is in the identity file.
    pub generating: Option<u8>,
}

impl Applied {
    /// Whether the card holds every credential the record names.
    #[must_use]
    pub fn complete(self) -> bool {
        self.puk && self.pin
    }
}

/// One string of decimal digits, drawn from the kernel's pool without bias.
fn digits(length: usize) -> Result<Zeroizing<String>> {
    let mut source =
        std::fs::File::open(ENTROPY_SOURCE).map_err(|cause| Error::EntropyUnreadable {
            source: ENTROPY_SOURCE,
            cause,
        })?;

    let mut drawn = Zeroizing::new(String::with_capacity(length));
    let mut byte = Zeroizing::new([0_u8; 1]);
    while drawn.len() < length {
        source
            .read_exact(byte.as_mut_slice())
            .map_err(|cause| Error::EntropyUnreadable {
                source: ENTROPY_SOURCE,
                cause,
            })?;
        let Some(&value) = byte.first() else {
            continue;
        };
        if value >= UNBIASED_CEILING {
            continue;
        }
        let index = usize::from(value).checked_rem(DIGITS.len());
        if let Some(&digit) = index.and_then(|index| DIGITS.get(index)) {
            drawn.push(char::from(digit));
        }
    }
    Ok(drawn)
}

/// What a card's PIV applet reports about itself, read before anything changes.
///
/// Every field is the card's own answer, read without a PIN and so without
/// spending a retry. A default is reported only by firmware 5.3 and later,
/// whose metadata carries the flag; an older card reports none, and is treated
/// as one whose access is somebody's rather than as a blank one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// The card says its PIN is the factory one.
    pub default_pin: bool,
    /// The card says its PUK is the factory one.
    pub default_puk: bool,
    /// The card says its management key is the factory one, and does not
    /// report holding a key under its PIN.
    pub default_management_key: bool,
    /// The retired slots, numbered one to twenty as the age plugin numbers
    /// them, that hold a key or a certificate.
    pub occupied: Vec<u8>,
}

/// One change provisioning makes to a card's access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A random management key, generated by `ykman` and stored on the card
    /// under the PIN.
    ProtectManagementKey,
    /// The PUK, from the factory one to the record's.
    ChangePuk,
    /// The PIN, from the factory one to the record's.
    ChangePin,
}

impl Report {
    /// The changes this card still needs, in the order they are made.
    ///
    /// Each is made only from a default the card itself reports, so no
    /// current value is ever a guess. The management key comes first, while
    /// the PIN that protects it is still the reported factory one: `ykman`
    /// sets the key and then stores it in two writes, and an interruption
    /// between them loses that key, which on a card holding nothing yet costs
    /// a reset of an empty applet. The PUK precedes the PIN so a run that stops
    /// between them leaves the factory PIN in force, which the record covers.
    #[must_use]
    pub fn steps(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        if self.default_management_key && self.default_pin {
            steps.push(Step::ProtectManagementKey);
        }
        if self.default_puk {
            steps.push(Step::ChangePuk);
        }
        if self.default_pin {
            steps.push(Step::ChangePin);
        }
        steps
    }

    /// Whether the card reports anything in retired slot `slot`.
    #[must_use]
    pub fn occupies(&self, slot: u8) -> bool {
        self.occupied.contains(&slot)
    }
}

/// The `ykman` command, and how it is reached.
#[derive(Debug, Clone)]
pub struct Ykman {
    program: PathBuf,
    leader: Option<pty::SessionLeader>,
}

impl Default for Ykman {
    fn default() -> Self {
        Self::from_environment()
    }
}

/// `ykman list --serials`, which prints one serial per line.
#[must_use]
pub fn list_arguments() -> Vec<String> {
    vec!["list".to_owned(), "--serials".to_owned()]
}

/// `ykman --device <serial> piv info`, the state probe.
#[must_use]
pub fn info_arguments(serial: &str) -> Vec<String> {
    device(serial, &["piv", "info"])
}

/// The PIV slot a retired slot number names, as `ykman` spells it: retired
/// slot 1 is `82`, retired slot 20 is `95`.
#[must_use]
pub fn piv_slot(retired: u8) -> String {
    format!("{:x}", 0x81 + u16::from(retired))
}

/// `ykman --device <serial> piv keys info <slot>`, which reads the slot's key
/// metadata without a PIN on firmware 5.3 and later.
///
/// The plugin, and `piv info`, find a slot's identity through its certificate;
/// a key generated without one is visible only to this.
#[must_use]
pub fn key_info_arguments(serial: &str, retired: u8) -> Vec<String> {
    device(serial, &["piv", "keys", "info", &piv_slot(retired)])
}

/// `ykman --device <serial> piv access change-pin -P <factory>`.
///
/// The new PIN is not here. `-n` is omitted so that `ykman` prompts for it, and
/// the prompt is answered on a pseudo-terminal; the module documentation says why
/// an argument vector is not an acceptable channel for it. `-P` carries the
/// factory default, which is a published constant rather than a credential, and
/// carrying it is what leaves the remaining prompts asking for one value.
#[must_use]
pub fn change_pin_arguments(serial: &str) -> Vec<String> {
    device(serial, &["piv", "access", "change-pin", "-P", FACTORY_PIN])
}

/// `ykman --device <serial> piv access change-puk -p <factory>`.
///
/// The new PUK is prompted for, exactly as the new PIN is, and for the same
/// reason.
#[must_use]
pub fn change_puk_arguments(serial: &str) -> Vec<String> {
    device(serial, &["piv", "access", "change-puk", "-p", FACTORY_PUK])
}

/// `ykman --device <serial> piv access change-management-key --protect
/// --generate -m <factory key> -P <factory PIN> -f`.
///
/// `--protect` is what puts the key on the card under the PIN and `--generate` is
/// what makes it random. Together they mean the management key is never a string
/// this process holds, which is why nothing stores it: PIN possession is
/// management possession, and the PIN is what custody holds.
///
/// The current key and the PIN are the factory ones, carried as options, and the
/// drive runs only on a card that reports both as the ones in force. With both
/// given, `-f` leaves `ykman` nothing to ask: without `-m`, `-f` makes it refuse
/// with "Management key required." before anything changes, and without `-f` it
/// would prompt for the current key.
#[must_use]
pub fn protect_management_key_arguments(serial: &str) -> Vec<String> {
    device(
        serial,
        &[
            "piv",
            "access",
            "change-management-key",
            "--protect",
            "--generate",
            "-m",
            FACTORY_MANAGEMENT_KEY,
            "-P",
            FACTORY_PIN,
            "-f",
        ],
    )
}

/// The serials in what `ykman list --serials` printed.
///
/// A pure reading of the output, so the enumeration and the refusals over it are
/// asserted without a reader answering.
#[must_use]
pub fn serials_in(printed: &str) -> Vec<String> {
    printed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// What `ykman piv info` reports.
///
/// A pure reading, for the reason [`serials_in`] is one: the question the runtime
/// asks a card is a question about a string, and the coupling to `ykman`'s own
/// sentences is one constant each rather than a subprocess a test would have to
/// arrange.
#[must_use]
pub fn report_in(reported: &str) -> Report {
    let has = |line: &str| reported.lines().any(|seen| seen.trim() == line);
    let occupied = reported
        .lines()
        .filter_map(|line| {
            let (_, after) = line
                .trim()
                .strip_prefix("Slot ")?
                .split_once(RETIRED_SLOT)?;
            after.split(')').next()?.parse::<u8>().ok()
        })
        .collect();
    Report {
        default_pin: has(DEFAULT_PIN),
        default_puk: has(DEFAULT_PUK),
        default_management_key: has(DEFAULT_MANAGEMENT_KEY) && !has(MANAGEMENT_KEY_PROTECTED),
        occupied,
    }
}

/// The serial every construction in [`every_argument_vector`] is built over.
const FIXTURE_SERIAL: &str = "00000000";

/// Every word any construction in this module may contain.
///
/// Read by the module's own test rather than by the runtime, which is why it is
/// marked as such: the claim it carries is a claim about this module's source, and
/// a runtime that consulted it would be checking its own arithmetic.
///
/// The other half of what [`every_argument_vector`] is for: a construction that
/// carried a generated credential would carry a word that is not on this list, and
/// the module's own test is what says so. Extending the list is therefore a
/// deliberate act with a reviewer attached, which is the property wanted — the
/// three credential-shaped entries here are the published factory defaults and
/// are named so that adding a *fourth* cannot pass unnoticed.
#[cfg(test)]
const PUBLIC_WORDS: [&str; 21] = [
    "list",
    "--serials",
    "--device",
    FIXTURE_SERIAL,
    "piv",
    "info",
    "keys",
    // Retired slot 1's PIV id, which the fixture's key probe names.
    "82",
    "access",
    "change-pin",
    "change-puk",
    "change-management-key",
    "--protect",
    "--generate",
    "-f",
    // The three options that carry a value, and the three values they carry.
    // Each is a constant every card ships with, documented by Yubico and
    // identical everywhere, so reading one off a process listing grants nothing.
    // Nothing safix generated is here, and nothing safix generated can be added
    // without this list growing under review.
    "-P",
    FACTORY_PIN,
    "-p",
    FACTORY_PUK,
    "-m",
    FACTORY_MANAGEMENT_KEY,
];

/// Every argument vector this module can construct, over one fixture input.
///
/// The instrument behind two claims. "No code path issues an OTP command" is
/// otherwise something about code nobody read; here it is a statement about a list
/// the module's own tests hold complete. So is "no construction carries a
/// credential", which is the claim the change to prompt-driven provisioning
/// exists to make true.
#[must_use]
pub fn every_argument_vector() -> Vec<Vec<String>> {
    vec![
        list_arguments(),
        info_arguments(FIXTURE_SERIAL),
        key_info_arguments(FIXTURE_SERIAL, 1),
        change_pin_arguments(FIXTURE_SERIAL),
        change_puk_arguments(FIXTURE_SERIAL),
        protect_management_key_arguments(FIXTURE_SERIAL),
    ]
}

/// The device selector every per-card invocation carries, then the rest.
fn device(serial: &str, rest: &[&str]) -> Vec<String> {
    let mut arguments = vec!["--device".to_owned(), serial.to_owned()];
    arguments.extend(rest.iter().map(|word| (*word).to_owned()));
    arguments
}

impl Ykman {
    /// The binary [`PROGRAM_OVERRIDE`] names, or `ykman`.
    #[must_use]
    pub fn from_environment() -> Self {
        Self {
            program: std::env::var_os(PROGRAM_OVERRIDE)
                .filter(|value| !value.is_empty())
                .map_or_else(|| PathBuf::from("ykman"), PathBuf::from),
            leader: None,
        }
    }

    /// The same, with every prompted drive run through `leader`, which leads the
    /// drive's session. Without one, a prompted drive is refused rather than
    /// run in this process's session.
    #[must_use]
    pub fn led_by(mut self, leader: Option<pty::SessionLeader>) -> Self {
        self.leader = leader;
        self
    }

    /// The program name, for a refusal that has to name it.
    #[must_use]
    pub fn program(&self) -> String {
        self.program.display().to_string()
    }

    /// Every connected card's serial, in the order `ykman` lists them.
    ///
    /// # Errors
    ///
    /// [`Error::YkmanUnavailable`] when the binary cannot be run and
    /// [`Error::PcscdUnavailable`] when it runs and finds no smartcard service.
    pub fn serials(&self) -> Result<Vec<String>> {
        let finished = self.capture(&list_arguments())?;
        let complaint = String::from_utf8_lossy(&finished.stderr);
        if complaint.to_lowercase().contains(NO_SMARTCARD_SERVICE) {
            return Err(Error::PcscdUnavailable);
        }
        Ok(serials_in(&String::from_utf8_lossy(&finished.stdout)))
    }

    /// The one card this run acts on.
    ///
    /// A named serial is taken as given and is not checked against the readers,
    /// because the tools this hands it to check it themselves and produce their
    /// own account of a card that is not there. What is refused here is the
    /// ambiguity a bare invocation cannot resolve.
    ///
    /// # Errors
    ///
    /// [`Error::NoCardConnected`] when nothing answers, and
    /// [`Error::CardsAmbiguous`] when more than one does and none was named.
    pub fn select(&self, named: Option<&str>) -> Result<String> {
        if let Some(serial) = named {
            return Ok(serial.to_owned());
        }
        let serials = self.serials()?;
        match serials.as_slice() {
            [] => Err(Error::NoCardConnected),
            [only] => Ok(only.clone()),
            _ => Err(Error::CardsAmbiguous { serials }),
        }
    }

    /// What this card reports about its own access and slots.
    ///
    /// # Errors
    ///
    /// [`Error::YkmanUnavailable`] when the binary cannot be run and
    /// [`Error::CardCommandFailed`] when it refuses.
    pub fn report(&self, serial: &str) -> Result<Report> {
        let arguments = info_arguments(serial);
        let finished = self.capture(&arguments)?;
        if !finished.status.success() {
            return Err(Self::refused(&arguments, &finished));
        }
        Ok(report_in(&String::from_utf8_lossy(&finished.stdout)))
    }

    /// Whether a retired slot holds a key, read without a PIN.
    ///
    /// `Some(true)` when `ykman` describes the slot's key, `Some(false)` when it
    /// says no key is stored there, and `None` when it cannot answer, which is
    /// what a card older than firmware 5.3 does: such a card's key without a
    /// certificate is not detectable by any command that needs no PIN.
    ///
    /// # Errors
    ///
    /// [`Error::YkmanUnavailable`] when the binary cannot be run.
    pub fn slot_holds_key(&self, serial: &str, retired: u8) -> Result<Option<bool>> {
        let finished = self.capture(&key_info_arguments(serial, retired))?;
        if finished.status.success() {
            return Ok(Some(true));
        }
        let absent = [&finished.stderr, &finished.stdout]
            .into_iter()
            .any(|said| String::from_utf8_lossy(said).contains("No key stored in slot"));
        Ok(absent.then_some(false))
    }

    /// Make one provisioning change.
    ///
    /// The new PUK and the new PIN are written down a pseudo-terminal rather
    /// than into an argument vector, which is what the shape of this function is
    /// for: two answers each, because `ykman` asks for the new value and then for
    /// it again as a confirmation. The management key drive asks nothing.
    ///
    /// # Errors
    ///
    /// [`Error::YkmanUnavailable`] when the binary cannot be run,
    /// [`Error::CardPinRejected`] when a drive asks past its bound, and
    /// [`Error::CardCommandFailed`] carrying `ykman`'s own message when it
    /// refuses.
    pub fn apply(
        &self,
        serial: &str,
        step: Step,
        credentials: &Credentials,
        progress: &dyn Progress,
        idle_limit: Duration,
    ) -> Result<()> {
        match step {
            Step::ProtectManagementKey => {
                let arguments = protect_management_key_arguments(serial);
                let finished = self.capture(&arguments)?;
                if finished.status.success() {
                    Ok(())
                } else {
                    Err(Self::refused(&arguments, &finished))
                }
            }
            Step::ChangePuk => {
                let Some(puk) = credentials.puk_secret()? else {
                    return Err(Error::CardCommandFailed {
                        arguments: change_puk_arguments(serial).join(" "),
                        output: String::from(
                            "a PUK change was asked for with no PUK in the record",
                        ),
                    });
                };
                self.prompted(
                    serial,
                    &change_puk_arguments(serial),
                    &puk,
                    2,
                    progress,
                    idle_limit,
                )
            }
            Step::ChangePin => self.prompted(
                serial,
                &change_pin_arguments(serial),
                &credentials.pin_secret()?,
                2,
                progress,
                idle_limit,
            ),
        }
    }

    /// One invocation whose prompts are answered on a pseudo-terminal.
    ///
    /// Standard error is the terminal, so `ykman`'s own account of a refusal
    /// arrives in the transcript rather than on a captured pipe — which is where
    /// the refusal below takes it from.
    fn prompted(
        &self,
        serial: &str,
        arguments: &[String],
        answer: &Secret,
        limit: usize,
        progress: &dyn Progress,
        idle_limit: Duration,
    ) -> Result<()> {
        let mut command = Command::new(&self.program);
        command.args(arguments);

        let session = pty::answering(
            &command,
            self.leader.as_ref(),
            answer,
            limit,
            serial,
            progress,
            idle_limit,
        )
        // The wrapper names the program it could not run as the plugin,
        // because the plugin is its other caller; here it is ykman, and a
        // refusal that named the wrong binary would send the operator to the
        // wrong missing tool.
        .map_err(|refusal| match refusal {
            Error::PluginUnavailable { program, cause } => {
                Error::YkmanUnavailable { program, cause }
            }
            other => other,
        })?;

        if session.status == 0 {
            return Ok(());
        }
        Err(Error::CardCommandFailed {
            arguments: arguments.join(" "),
            output: session.terminal.trim_end_matches('\n').to_owned(),
        })
    }

    /// One invocation, with both streams captured.
    ///
    /// Captured rather than inherited because one line of standard error is an
    /// outcome this runtime distinguishes and the rest is carried into a refusal
    /// verbatim, so `ykman`'s own account of a card reaches the operator.
    fn capture(&self, arguments: &[String]) -> Result<std::process::Output> {
        Command::new(&self.program)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|cause| Error::YkmanUnavailable {
                program: self.program(),
                cause,
            })
    }

    /// A refusal carrying what was said and what came back.
    ///
    /// The arguments go in verbatim, which they can because no construction in
    /// this module carries a credential — `PUBLIC_WORDS` is what holds that, and
    /// it is what let the redaction this used to need be deleted rather than
    /// maintained.
    fn refused(arguments: &[String], finished: &std::process::Output) -> Error {
        let complaint = String::from_utf8_lossy(&finished.stderr);
        Error::CardCommandFailed {
            arguments: arguments.join(" "),
            output: complaint.trim_end_matches('\n').to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_construction_reaches_the_otp_applet() {
        for arguments in every_argument_vector() {
            assert!(
                !arguments.iter().any(|word| word == "otp"),
                "an argument vector names the OTP applet: {arguments:?}"
            );
        }
    }

    #[test]
    fn every_per_card_construction_selects_the_card_it_is_about() {
        let vectors = every_argument_vector();
        let per_card: Vec<&Vec<String>> = vectors
            .iter()
            .filter(|arguments| arguments.iter().any(|word| word == "piv"))
            .collect();
        assert_eq!(per_card.len(), 5, "the per-card constructions are five");
        for arguments in per_card {
            assert_eq!(
                arguments.first().map(String::as_str),
                Some("--device"),
                "a per-card invocation does not select the card: {arguments:?}"
            );
        }
    }

    #[test]
    fn the_management_key_is_generated_and_protected_from_the_factory_values_alone() {
        let arguments = protect_management_key_arguments("12345678");
        assert!(arguments.iter().any(|word| word == "--protect"));
        assert!(arguments.iter().any(|word| word == "--generate"));
        let follows = |flag: &str| {
            arguments
                .iter()
                .position(|word| word == flag)
                .and_then(|at| arguments.get(at.saturating_add(1)))
                .cloned()
        };
        assert_eq!(follows("-m").as_deref(), Some(FACTORY_MANAGEMENT_KEY));
        assert_eq!(follows("-P").as_deref(), Some(FACTORY_PIN));
        assert!(
            arguments.iter().any(|word| word == "-f"),
            "without -f, ykman would prompt for what the options already carry"
        );
        assert!(
            !arguments
                .iter()
                .any(|word| word == "-n" || word == "--new-management-key"),
            "a new management key was named, so one was chosen off the card"
        );
    }

    /// No construction carries anything but a word from the published list.
    ///
    /// The whole of the argument-vector claim, and it is stated over the words
    /// rather than over a redaction: a generated credential is by construction not
    /// a word anybody wrote into this module, so a vector holding one holds a word
    /// that is not on the list. That is why the redaction this replaced could be
    /// deleted rather than kept in step.
    #[test]
    fn no_construction_carries_anything_but_a_public_word() {
        for arguments in every_argument_vector() {
            for word in &arguments {
                assert!(
                    PUBLIC_WORDS.contains(&word.as_str()),
                    "a construction carries a word that is not public: {word} in {arguments:?}"
                );
            }
        }
    }

    /// The two option-borne values are the published factory defaults and nothing
    /// else, and no option takes a new credential.
    #[test]
    fn the_only_credential_shaped_options_are_the_factory_defaults() {
        let flags: Vec<String> = every_argument_vector().concat();
        for asks_for_a_new_value in ["-n", "--new-pin", "--new-puk", "--pin", "--management-key"] {
            assert!(
                !flags.iter().any(|word| word == asks_for_a_new_value),
                "{asks_for_a_new_value} would carry a generated credential in argv"
            );
        }
        // `-P` and `-p` do appear, and what follows each is the constant every
        // card ships with rather than anything this run minted.
        let follows = |flag: &str| -> Option<String> {
            flags
                .iter()
                .position(|word| word == flag)
                .and_then(|at| flags.get(at.saturating_add(1)))
                .cloned()
        };
        assert_eq!(follows("-P").as_deref(), Some(FACTORY_PIN));
        assert_eq!(follows("-p").as_deref(), Some(FACTORY_PUK));
        assert_eq!(follows("-m").as_deref(), Some(FACTORY_MANAGEMENT_KEY));
    }

    #[test]
    fn a_generated_pin_and_puk_are_eight_digits_and_differ() {
        let credentials = Credentials::generate().expect("the kernel's pool is readable");
        let shown = |value: &Secret| {
            let mut written = Vec::new();
            value.write_to(&mut written).expect("a vec can be written");
            String::from_utf8(written).expect("digits are text")
        };
        let pin = shown(&credentials.pin_secret().expect("a slice can be read"));
        let puk = shown(
            &credentials
                .puk_secret()
                .expect("a slice can be read")
                .expect("generate produces both halves"),
        );
        for value in [&pin, &puk] {
            assert_eq!(value.len(), CREDENTIAL_LENGTH);
            assert!(value.bytes().all(|byte| byte.is_ascii_digit()));
        }
        assert_ne!(pin, puk, "the PUK collapsed into the PIN");
        assert_ne!(pin, FACTORY_PIN);
        assert_ne!(puk, FACTORY_PUK);
    }

    #[test]
    fn the_custody_record_names_both_halves_when_both_were_generated() {
        let credentials = Credentials {
            pin: Zeroizing::new(String::from("11111111")),
            puk: Some(Zeroizing::new(String::from("22222222"))),
        };
        let mut written = Vec::new();
        credentials
            .record()
            .expect("a slice can be read")
            .write_to(&mut written)
            .expect("a vec can be written");
        assert_eq!(written, b"PIN=11111111\nPUK=22222222");
    }

    #[test]
    fn a_pending_record_says_what_the_card_took_and_reads_back() {
        let credentials = Credentials {
            pin: Zeroizing::new(String::from("11111111")),
            puk: Some(Zeroizing::new(String::from("22222222"))),
        };
        let text = |applied| {
            let mut written = Vec::new();
            credentials
                .custody_record(applied)
                .expect("a slice can be read")
                .write_to(&mut written)
                .expect("a vec can be written");
            written
        };
        let nothing = text(Applied::default());
        assert_eq!(
            nothing,
            b"PIN=11111111\nPUK=22222222\nSTATE=pending\nAPPLIED="
        );
        let puk_only = text(Applied {
            puk: true,
            ..Applied::default()
        });
        assert_eq!(
            puk_only,
            b"PIN=11111111\nPUK=22222222\nSTATE=pending\nAPPLIED=puk"
        );
        let both = Applied {
            puk: true,
            pin: true,
            generating: None,
        };
        let generating = Applied {
            generating: Some(3),
            ..both
        };
        assert_eq!(
            text(generating),
            b"PIN=11111111\nPUK=22222222\nSTATE=current\nAPPLIED=puk pin\nGENERATING=3"
        );
        assert_eq!(
            text(both),
            b"PIN=11111111\nPUK=22222222\nSTATE=current\nAPPLIED=puk pin"
        );

        for (written, expected) in [
            (nothing, Applied::default()),
            (
                puk_only,
                Applied {
                    puk: true,
                    ..Applied::default()
                },
            ),
            (text(both), both),
            (text(generating), generating),
        ] {
            let (read, applied) =
                Credentials::from_custody_record(&written).expect("it is a record");
            assert_eq!(applied, expected);
            assert_eq!(read.pin.as_str(), "11111111");
            assert_eq!(read.puk.as_deref().map(String::as_str), Some("22222222"));
        }
    }

    #[test]
    fn a_record_from_before_records_carried_state_reads_as_current() {
        let (_, applied) = Credentials::from_custody_record(b"PIN=11111111\nPUK=22222222")
            .expect("it is a record");
        assert!(applied.complete());
        assert!(Credentials::from_custody_record(b"something else").is_none());
    }

    /// What `ykman` 5.9.2 prints for a card nobody has provisioned, line for
    /// line in the order `pretty_print` writes `get_piv_info`'s result: the
    /// summary dictionary first, then the warnings appended after it, then the
    /// objects.
    const FACTORY_INFO: &str = "\
PIV version:              5.4.3
PIN tries remaining:      3/3
PUK tries remaining:      3/3
Management key algorithm: TDES
WARNING: Using default PIN!
WARNING: Using default PUK!
WARNING: Using default Management key!
CHUID:                    No data available
CCC:                      No data available
";

    #[test]
    fn a_factory_card_needs_every_step_in_order() {
        let report = report_in(FACTORY_INFO);
        assert!(report.default_pin && report.default_puk && report.default_management_key);
        assert_eq!(
            report.steps(),
            vec![Step::ProtectManagementKey, Step::ChangePuk, Step::ChangePin]
        );
    }

    #[test]
    fn a_provisioned_card_needs_nothing_and_reports_its_slots() {
        let provisioned = "\
PIV version:              5.4.3
PIN tries remaining:      3/3
PUK tries remaining:      3/3
Management key algorithm: TDES
Management key is stored on the YubiKey, protected by PIN.
CHUID:                    No data available
Slot 82 (RETIRED1):
  Private key type: ECCP256
Slot 9A (AUTHENTICATION):
  Private key type: ECCP256
Slot 8B (RETIRED10):
  Private key type: EMPTY
";
        let report = report_in(provisioned);
        assert_eq!(report.steps(), Vec::<Step>::new());
        assert_eq!(report.occupied, vec![1, 10]);
        assert!(report.occupies(1) && !report.occupies(2));
    }

    #[test]
    fn only_a_default_the_card_reports_is_ever_changed_from() {
        // A card whose PIN was changed by hand but whose management key was not
        // protected: the old probe read it as factory-fresh and submitted the
        // factory PUK and PIN to it, a retry each. Its own report says neither is
        // the default, so nothing is changed and the PIN is somebody's to give.
        let changed_by_hand = "\
PIN tries remaining:      3/3
PUK tries remaining:      3/3
WARNING: Using default Management key!
";
        assert_eq!(report_in(changed_by_hand).steps(), Vec::<Step>::new());

        // A run that stopped after the management key and the PUK: only the PIN
        // is left, and it is still the factory one.
        let half_done = "\
WARNING: Using default PIN!
Management key is stored on the YubiKey, protected by PIN.
";
        assert_eq!(report_in(half_done).steps(), vec![Step::ChangePin]);

        // Firmware before 5.3 has no metadata, so it reports no default at all,
        // and nothing is changed on it.
        assert_eq!(
            report_in("PIN tries remaining:      3\n").steps(),
            Vec::<Step>::new()
        );
        assert_eq!(report_in("").steps(), Vec::<Step>::new());
    }

    #[test]
    fn the_serials_are_the_non_empty_lines_and_nothing_else() {
        assert_eq!(
            serials_in("12345678\n87654321\n"),
            vec![String::from("12345678"), String::from("87654321")]
        );
        assert_eq!(
            serials_in("  12345678  \n\n"),
            vec![String::from("12345678")]
        );
        assert_eq!(serials_in(""), [] as [String; 0]);
        assert_eq!(serials_in("\n\n"), [] as [String; 0]);
    }

    #[test]
    fn an_absent_command_is_refused_by_name() {
        let ykman = Ykman {
            program: PathBuf::from("safix-no-such-ykman-command"),
            leader: None,
        };
        assert!(matches!(
            ykman.serials(),
            Err(Error::YkmanUnavailable { .. })
        ));
    }

    #[test]
    fn a_named_serial_is_taken_without_asking_the_readers() {
        let ykman = Ykman {
            program: PathBuf::from("safix-no-such-ykman-command"),
            leader: None,
        };
        assert_eq!(
            ykman.select(Some("12345678")).ok(),
            Some(String::from("12345678")),
            "a named serial reached for the readers anyway"
        );
    }
}
