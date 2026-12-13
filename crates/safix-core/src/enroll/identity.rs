//! One age identity in one retired slot, and the block that names it.
//!
//! The generator is `age-plugin-yubikey --generate`, driven under
//! [`pty`] because it reads the PIN from a terminal. Everything else
//! it needs is a flag, so the argument vector below is built without a card and
//! is asserted without one.
//!
//! # What comes back, and from where
//!
//! An identity block on standard output. It is a document rather than a message:
//! six comment lines of metadata, one of which names the recipient, and one line
//! holding the stub — which is a pointer to a slot on a card and not a private
//! key, because the private key never leaves the card and cannot.
//!
//! The recipient is read out of that block's own `Recipient:` comment. The
//! plugin also echoes it to standard error when standard output is not a
//! terminal, which under the wrapper it is not, so the same string arrives twice;
//! the block is what is read, because it is the thing being appended and a
//! recipient read from anywhere else could disagree with the block it is filed
//! beside.
//!
//! # Where the block goes
//!
//! Onto the end of the same identity file [`keygen`](crate::keygen) appends to,
//! under [`keygen`](crate::keygen)'s discipline: appended, never truncated, mode
//! `0600`. sops tries every identity in that file, so a card's stub beside the
//! software identities is a working state and the card becomes a peer of them —
//! which is what makes it capable of being the only one left, later, by an act
//! that is not this one's.
//!
//! # The policies, and the one that is refused
//!
//! `pin-policy once` and `touch-policy cached`, which is what the fleet's
//! already-enrolled cards carry. `touch-policy never` is refused rather than
//! passed through: a card that decrypts without a touch is a file with a
//! smartcard's latency, and the touch is the property being bought.

use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::secret::Secret;

use super::pty;

/// The environment variable that replaces the program, for checks.
pub const PROGRAM_OVERRIDE: &str = "SAFIX_AGE_PLUGIN_YUBIKEY";

/// The program a run reaches for when nothing overrides it.
pub const PROGRAM: &str = "age-plugin-yubikey";

/// The PIN policy the fleet's cards carry.
pub const DEFAULT_PIN_POLICY: &str = "once";

/// The touch policy the fleet's cards carry.
pub const DEFAULT_TOUCH_POLICY: &str = "cached";

/// The touch policy that is refused rather than accepted.
pub const REFUSED_TOUCH_POLICY: &str = "never";

/// The PIN policies the plugin accepts.
const PIN_POLICIES: [&str; 3] = ["never", "once", "always"];

/// The touch policies enrollment accepts: the plugin's, less the refused one.
const TOUCH_POLICIES: [&str; 2] = ["always", "cached"];

/// The retired slots the plugin numbers, one through twenty.
const SLOTS: std::ops::RangeInclusive<u8> = 1..=20;

/// The plugin releases enrollment accepts, as a version prefix.
///
/// 0.5, because that is the release whose identity block and `age1yubikey1`
/// recipient [`capture`] reads. 0.6 prints a tagged recipient instead, which no
/// enrollment can record, so it is refused before the card is touched rather
/// than after an identity is on it.
pub const SUPPORTED_RELEASE: &str = "0.5.";

/// The words the plugin's refusal of a PIN begins with.
///
/// `err-yk-wrong-pin` in `i18n/en-US/age_plugin_yubikey.ftl` at 0.5.1, which
/// ships that one locale, printed after `Error: ` as the generation ends: the
/// plugin asks once and does not ask again.
const WRONG_PIN: &str = "Invalid PIN (";

/// The line prefix the identity block names the recipient on.
///
/// Matched with its surrounding whitespace stripped, because it is a comment the
/// plugin indents for readability and the indentation is not part of the datum.
const RECIPIENT_LABEL: &str = "Recipient:";

/// The prefix of the one line of an identity block that is not a comment.
const STUB_PREFIX: &str = "AGE-PLUGIN-YUBIKEY-";

/// The prefix of an age recipient that names a card.
pub const HARDWARE_RECIPIENT_PREFIX: &str = "age1yubikey1";

/// What one generation was asked for.
#[derive(Debug, Clone)]
pub struct Request {
    /// The card, by serial.
    pub serial: String,
    /// The person the identity is named for.
    pub user: String,
    /// The retired slot to use, or the first empty one when absent.
    pub slot: Option<String>,
    /// The PIN policy, defaulting to [`DEFAULT_PIN_POLICY`].
    pub pin_policy: String,
    /// The touch policy, defaulting to [`DEFAULT_TOUCH_POLICY`].
    pub touch_policy: String,
}

impl Request {
    /// A request carrying the fleet's measured policies.
    #[must_use]
    pub fn new(user: &str, serial: &str) -> Self {
        Self {
            serial: serial.to_owned(),
            user: user.to_owned(),
            slot: None,
            pin_policy: DEFAULT_PIN_POLICY.to_owned(),
            touch_policy: DEFAULT_TOUCH_POLICY.to_owned(),
        }
    }

    /// The name the identity carries on the card.
    ///
    /// The person and the serial, because a card holds up to twenty identities
    /// and a slot listing that named only the tool would say nothing about which
    /// person's custody each one is.
    #[must_use]
    pub fn name(&self) -> String {
        format!("safix {} {}", self.user, self.serial)
    }
}

/// The identity block and the recipient inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// Every line of the block, as the plugin printed it, ending in a newline.
    pub block: String,
    /// The recipient the block names.
    pub recipient: String,
}

/// The argument vector `--generate` is driven with.
///
/// # Errors
///
/// [`Error::TouchPolicyNever`] when the touch is asked to be skipped, and
/// [`Error::CardOptionInvalid`] for a policy or a slot the plugin does not
/// accept.
pub fn generate_arguments(request: &Request) -> Result<Vec<String>> {
    if request.touch_policy == REFUSED_TOUCH_POLICY {
        return Err(Error::TouchPolicyNever);
    }
    let invalid = |flag: &'static str, value: &str, accepted: String| Error::CardOptionInvalid {
        flag,
        value: value.to_owned(),
        accepted,
    };
    if !TOUCH_POLICIES.contains(&request.touch_policy.as_str()) {
        return Err(invalid(
            "--touch-policy",
            &request.touch_policy,
            TOUCH_POLICIES.join(", "),
        ));
    }
    if !PIN_POLICIES.contains(&request.pin_policy.as_str()) {
        return Err(invalid(
            "--pin-policy",
            &request.pin_policy,
            PIN_POLICIES.join(", "),
        ));
    }
    if let Some(slot) = &request.slot
        && slot_number(slot).is_none()
    {
        return Err(invalid(
            "--slot",
            slot,
            format!("{} to {}", SLOTS.start(), SLOTS.end()),
        ));
    }

    let mut arguments = vec![
        "--generate".to_owned(),
        "--serial".to_owned(),
        request.serial.clone(),
        "--name".to_owned(),
        request.name(),
        "--pin-policy".to_owned(),
        request.pin_policy.clone(),
        "--touch-policy".to_owned(),
        request.touch_policy.clone(),
    ];
    // Absent only when the request names none; enrollment always names one,
    // chosen from the card's own report, so that the slot noted in custody
    // before the plugin runs is the one the key lands in.
    if let Some(slot) = &request.slot {
        arguments.push("--slot".to_owned());
        arguments.push(slot.clone());
    }
    Ok(arguments)
}

/// A `--slot` value as the retired slot it names, when it names one.
#[must_use]
pub fn slot_number(slot: &str) -> Option<u8> {
    slot.parse::<u8>()
        .ok()
        .filter(|number| SLOTS.contains(number))
}

/// One identity block an identity file already holds for a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The card's serial, from the block's own `Serial:` comment.
    pub serial: String,
    /// The retired slot the block points at.
    pub slot: u8,
    /// The block and its recipient.
    pub captured: Captured,
}

/// Every card identity block in an identity file, in file order.
///
/// What lets a run that stopped after appending a block finish from it rather
/// than generate a second identity on the same card. A block is the comment
/// lines before one stub line; one whose `Serial:` comment, slot or recipient
/// cannot be read is not counted.
#[must_use]
pub fn held_in(text: &str) -> Vec<Held> {
    let mut held = Vec::new();
    let mut block = String::new();
    for line in text.lines() {
        block.push_str(line);
        block.push('\n');
        if !line.trim_start().starts_with(STUB_PREFIX) {
            continue;
        }
        let location = block.lines().find_map(|line| {
            let rest = line
                .trim_start_matches(['#', ' ', '\t'])
                .strip_prefix("Serial:")?;
            let (serial, slot) = rest.split_once(", Slot:")?;
            Some((serial.trim().to_owned(), slot.trim().parse::<u8>().ok()?))
        });
        if let (Some((serial, slot)), Some(captured)) = (location, capture(&block)) {
            held.push(Held {
                serial,
                slot,
                captured,
            });
        }
        block.clear();
    }
    held
}

/// Refuse a plugin this enrollment cannot record the identity of.
///
/// Asked before anything on the card changes, because the alternative is
/// finding out from the plugin's output after it has generated a key.
///
/// # Errors
///
/// [`Error::PluginUnavailable`] when the plugin cannot be run, and
/// [`Error::PluginUnsupported`] when its version is not one enrollment reads.
pub fn require_supported() -> Result<()> {
    let program = program();
    let output = Command::new(&program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|cause| Error::PluginUnavailable {
            program: program.display().to_string(),
            cause,
        })?;
    let printed = String::from_utf8_lossy(&output.stdout);
    let found = version_in(&printed);
    if output.status.success() && found.as_deref().is_some_and(supported) {
        return Ok(());
    }
    Err(Error::PluginUnsupported {
        program: program.display().to_string(),
        found: found.unwrap_or_else(|| printed.trim().to_owned()),
        supported: format!("{SUPPORTED_RELEASE}x"),
    })
}

/// The version in what `age-plugin-yubikey --version` printed:
/// `age-plugin-yubikey 0.5.1`.
#[must_use]
pub fn version_in(printed: &str) -> Option<String> {
    printed
        .lines()
        .find_map(|line| line.trim().strip_prefix("age-plugin-yubikey "))
        .map(|version| version.trim().to_owned())
}

/// Whether enrollment reads what this plugin version prints.
#[must_use]
pub fn supported(version: &str) -> bool {
    version.starts_with(SUPPORTED_RELEASE)
}

/// The identity block and its recipient, out of what the plugin printed.
///
/// The block is every line from the first comment through the stub. Anything
/// before or after it — a warning, a blank line, whatever a future version adds
/// around it — is not part of the identity and is not appended to a file sops
/// reads.
#[must_use]
pub fn capture(printed: &str) -> Option<Captured> {
    let stub = printed
        .lines()
        .find(|line| line.trim_start().starts_with(STUB_PREFIX))?
        .trim()
        .to_owned();

    let mut block = String::new();
    for line in printed.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            block.push_str(line);
            block.push('\n');
            continue;
        }
        if trimmed.starts_with(STUB_PREFIX) {
            break;
        }
        // A blank or unrecognised line before the block resets it: the metadata
        // comments are contiguous with the stub they describe.
        block.clear();
    }
    block.push_str(&stub);
    block.push('\n');

    let recipient = printed.lines().find_map(|line| {
        line.trim_start_matches(['#', ' ', '\t'])
            .trim()
            .strip_prefix(RECIPIENT_LABEL)
            .map(|rest| rest.trim().to_owned())
    })?;
    if !recipient.starts_with(HARDWARE_RECIPIENT_PREFIX) {
        return None;
    }

    Some(Captured { block, recipient })
}

/// Generate the identity, answering the PIN prompt once, and capture the block.
///
/// # Errors
///
/// [`Error::TouchPolicyNever`] before anything runs,
/// [`Error::PluginUnavailable`] when the plugin cannot be run,
/// [`Error::CardPinRejected`] when the PIN was refused,
/// [`Error::PluginFailed`] when the plugin ran and refused, and
/// [`Error::PluginNoIdentity`] when it ran, succeeded, and printed no block.
pub fn generate(
    request: &Request,
    pin: &Secret,
    progress: &dyn Progress,
    leader: Option<&pty::SessionLeader>,
    idle_limit: Duration,
) -> Result<Captured> {
    let arguments = generate_arguments(request)?;
    let mut command = Command::new(program());
    command.args(&arguments);

    // One prompt. Plugin 0.5.1 asks once and ends on a refused PIN rather than
    // asking again, and the bound holds for a release that would ask again: a
    // second prompt is not answered, so a run spends at most one of the card's
    // retries.
    let session = pty::answering(
        &command,
        leader,
        pin,
        1,
        &request.serial,
        progress,
        idle_limit,
    )?;

    if session.status != 0 {
        if session.terminal.contains(WRONG_PIN) {
            return Err(Error::CardPinRejected {
                serial: request.serial.clone(),
            });
        }
        return Err(Error::PluginFailed {
            status: session.status,
        });
    }
    capture(&String::from_utf8_lossy(&session.stdout)).ok_or(Error::PluginNoIdentity)
}

/// The argument vector that prints the identity already in one slot.
///
/// Plugin 0.5.1's `--identity --slot` path (`print_single`) reads the slot's
/// key and certificate and prints them through the same `print_identity` a
/// generation ends with, so the block is the one generation would have
/// printed. It generates nothing and asks for no PIN.
#[must_use]
pub fn identity_arguments(serial: &str, slot: u8) -> Vec<String> {
    vec![
        String::from("--identity"),
        String::from("--serial"),
        serial.to_owned(),
        String::from("--slot"),
        slot.to_string(),
    ]
}

/// The identity a generation left in `slot` before its block was recorded.
///
/// # Errors
///
/// [`Error::PluginUnavailable`] when the plugin cannot be run,
/// [`Error::PluginFailed`] when it refuses, and [`Error::PluginNoIdentity`]
/// when it prints no block.
pub fn recover(serial: &str, slot: u8) -> Result<Captured> {
    let program = program();
    let output = Command::new(&program)
        .args(identity_arguments(serial, slot))
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|cause| Error::PluginUnavailable {
            program: program.display().to_string(),
            cause,
        })?;
    if !output.status.success() {
        return Err(Error::PluginFailed {
            status: output.status.code().unwrap_or(1),
        });
    }
    capture(&String::from_utf8_lossy(&output.stdout)).ok_or(Error::PluginNoIdentity)
}

/// The plugin binary [`PROGRAM_OVERRIDE`] names, or [`PROGRAM`].
#[must_use]
pub fn program() -> std::path::PathBuf {
    std::env::var_os(PROGRAM_OVERRIDE)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || std::path::PathBuf::from(PROGRAM),
            std::path::PathBuf::from,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `age-plugin-yubikey --generate` prints on standard output, in the
    /// shape `util::print_identity` renders it: the metadata comments, the
    /// recipient comment, then the stub. Synthetic throughout — the stub and the
    /// recipient are fixture strings and open nothing.
    const PRINTED: &str = "\
#       Serial: 12345678, Slot: 1
#         Name: safix alice 12345678
#      Created: Mon, 17 Aug 2026 00:00:00 +0000
#   PIN policy: Once   (A PIN is required once per session)
# Touch policy: Cached (A physical touch is required for decryption, and is cached for 15 seconds)
#    Recipient: age1yubikey1qfixture000000000000000000000000000000000000000000000000
AGE-PLUGIN-YUBIKEY-1QFIXTURE000000000000000000
";

    #[test]
    fn the_argument_vector_carries_the_serial_the_name_and_both_policies() {
        let arguments = generate_arguments(&Request::new("alice", "12345678"))
            .expect("the default policies are accepted");
        assert_eq!(
            arguments,
            vec![
                "--generate",
                "--serial",
                "12345678",
                "--name",
                "safix alice 12345678",
                "--pin-policy",
                "once",
                "--touch-policy",
                "cached",
            ]
        );
    }

    #[test]
    fn a_policy_or_slot_the_plugin_does_not_accept_is_refused_before_it_runs() {
        let refused = |change: &dyn Fn(&mut Request)| {
            let mut request = Request::new("alice", "12345678");
            change(&mut request);
            match generate_arguments(&request) {
                Err(Error::CardOptionInvalid { flag, .. }) => flag,
                _ => "accepted",
            }
        };
        assert_eq!(
            refused(&|request| request.pin_policy = String::from("sometimes")),
            "--pin-policy"
        );
        assert_eq!(
            refused(&|request| request.touch_policy = String::from("maybe")),
            "--touch-policy"
        );
        for slot in ["0", "21", "one"] {
            assert_eq!(
                refused(&|request| request.slot = Some(slot.to_owned())),
                "--slot"
            );
        }
        let mut request = Request::new("alice", "12345678");
        request.slot = Some(String::from("20"));
        assert!(generate_arguments(&request).is_ok());
    }

    #[test]
    fn only_the_release_whose_identity_is_read_is_supported() {
        assert_eq!(
            version_in("age-plugin-yubikey 0.5.1\n").as_deref(),
            Some("0.5.1")
        );
        assert!(supported("0.5.0") && supported("0.5.1"));
        assert!(!supported("0.6.0") && !supported("0.4.0") && !supported("0.50.0"));
        assert_eq!(version_in("something else"), None);
    }

    #[test]
    fn an_identity_file_names_each_card_block_it_holds() {
        let text = format!(
            "# created: 2026-08-17\n# public key: age1software\nAGE-SECRET-KEY-1FIXTURE\n{PRINTED}{}",
            PRINTED
                .replace("12345678, Slot: 1", "12345678, Slot: 2")
                .replace("qfixture", "qsecond")
        );
        let held = held_in(&text);
        assert_eq!(held.len(), 2, "{held:?}");
        let first = held.first().expect("two blocks");
        let second = held.get(1).expect("two blocks");
        assert_eq!((first.serial.as_str(), first.slot), ("12345678", 1));
        assert_eq!(second.slot, 2);
        assert!(second.captured.recipient.starts_with("age1yubikey1qsecond"));
        assert_eq!(first.captured.block, PRINTED);
    }

    #[test]
    fn no_slot_is_named_so_the_plugin_picks_the_first_empty_one() {
        let arguments = generate_arguments(&Request::new("alice", "12345678"))
            .expect("the default policies are accepted");
        assert!(!arguments.iter().any(|word| word == "--slot"));

        let mut named = Request::new("alice", "12345678");
        named.slot = Some(String::from("3"));
        let arguments = generate_arguments(&named).expect("a named slot is accepted");
        assert!(arguments.windows(2).any(|pair| pair == ["--slot", "3"]));
    }

    #[test]
    fn a_touch_policy_of_never_is_refused_before_anything_runs() {
        let mut request = Request::new("alice", "12345678");
        request.touch_policy = String::from("never");
        assert!(matches!(
            generate_arguments(&request),
            Err(Error::TouchPolicyNever)
        ));
    }

    #[test]
    fn the_block_and_the_recipient_come_out_of_what_the_plugin_printed() {
        let captured = capture(PRINTED).expect("the fixture is a whole block");
        assert_eq!(
            captured.recipient,
            "age1yubikey1qfixture000000000000000000000000000000000000000000000000"
        );
        assert_eq!(captured.block, PRINTED);
        assert!(
            captured.block.ends_with('\n'),
            "the block ends in a newline"
        );
    }

    #[test]
    fn the_block_holds_no_private_key_because_there_is_none_to_hold() {
        let captured = capture(PRINTED).expect("the fixture is a whole block");
        assert!(!captured.block.contains("AGE-SECRET-KEY"));
        assert!(captured.block.contains(STUB_PREFIX));
    }

    #[test]
    fn chatter_around_the_block_is_not_part_of_it() {
        let noisy = format!("a warning nobody asked for\n\n{PRINTED}\nand a trailing note\n");
        let captured = capture(&noisy).expect("the block is still in there");
        assert_eq!(captured.block, PRINTED);
    }

    #[test]
    fn output_with_no_stub_captures_nothing() {
        assert_eq!(capture("#    Recipient: age1yubikey1qq\n"), None);
        assert_eq!(capture(""), None);
    }

    #[test]
    fn a_block_whose_recipient_is_not_a_cards_captures_nothing() {
        let software = PRINTED.replace("age1yubikey1q", "age1q");
        assert_eq!(capture(&software), None);
    }

    #[test]
    fn a_hybrid_recipient_line_captures_nothing() {
        let hybrid = PRINTED.replace(
            "age1yubikey1qfixture000000000000000000000000000000000000000000000000",
            &format!("age1pq1{}", "q".repeat(1952)),
        );
        assert_ne!(hybrid, PRINTED);
        assert_eq!(capture(&hybrid), None);
    }

    #[test]
    fn the_identity_is_named_for_the_person_and_the_card() {
        assert_eq!(
            Request::new("alice", "12345678").name(),
            "safix alice 12345678"
        );
    }
}
