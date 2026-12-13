//! The card surface the enrollment suite is driven against.
//!
//! # Why stubbing these is permitted where stubbing sops is not
//!
//! sops is what safix's claims are *about*: "the value was encrypted to this
//! audience" is a statement about a sops document, so a stubbed sops would
//! establish that safix said the right things to a program that agreed with it.
//!
//! `ykman`, `age-plugin-yubikey` and the two password stores are boundaries safix
//! delegates across, and the claims are about the delegation: that the PIN and
//! the PUK safix generated are distinct and reach `ykman` down a prompt rather
//! than in an argument vector, that the management key is generated on the card
//! and named nowhere, that each prompted drive is answered a bounded number of
//! times, that a credential reaches a store on standard input, and that no path
//! issues an OTP command. Every one of those is a statement about what safix does
//! at the boundary, and a stub that records what it was handed answers it better
//! than the real tool, because it can be asked what it saw.
//!
//! There is a second reason here that the clan stub does not have, and it is the
//! whole reason this file is one binary with four roles rather than a set of
//! wrappers around the real tools. The real tools act on hardware, and the two
//! cards this fleet has hold the master identities for everything it owns: a
//! `ykman piv reset` or a write to OTP slot 2 is an irreversible loss of the
//! fleet's secrets and of the password database that opens them. A suite that
//! drove the real `ykman` would be one bad argument away from that, whatever it
//! intended. So no check in this repository ever runs it, and the card the suite
//! knows is this file.
//!
//! What a stub cannot establish is that the arguments mean to `ykman` and to the
//! plugin what safix thinks they mean, or that a real card accepts them. That is
//! the operator's own first enrollment, and it is deliberately not automated.
//! Nor can it establish that the vectors mean to `secret-tool` and to
//! `keepassxc-cli` what safix thinks they mean. For `keepassxc-cli` that gap is
//! closed elsewhere: `checks.safix-store-cli` runs `tests/store_cli.rs`, which
//! drives the real command against a database it creates. No check in this
//! repository drives a real secret service, because the one a test could reach
//! is the operator's own.
//!
//! # The contracts these stand in for
//!
//! Read out of the tools rather than out of their documentation, at the revisions
//! `openspec/changes/archive/2026-08-17-enroll-hardware-custody/design.md` records:
//!
//! - `ykman list --serials` writes one serial per line to standard output.
//! - `ykman --device <serial> piv info` prints, in 5.9.2's `get_piv_info`
//!   order, the dictionary, then `WARNING: Using default PIN!`, `... PUK!` and
//!   `... Management key!` for each default still in use (firmware 5.3 and
//!   later only), then whether the management key is held on the card under
//!   the PIN, then the objects and one `Slot 82 (RETIRED1):` block per occupied
//!   slot. Asking costs no PIN retry.
//! - `ykman --device <serial> piv access change-pin|change-puk` take the current
//!   value as an option and, with `-n` omitted, prompt for the new one with a
//!   confirmation — one hidden read each, through `click`, which sets and restores
//!   the terminal around it the way `getpass` does.
//!   `change-management-key --protect --generate -m <factory key> -P <factory
//!   PIN> -f` puts a random key on the card under the PIN with no prompt.
//! - `age-plugin-yubikey --version` prints `age-plugin-yubikey <version>`.
//!   `--generate` writes its chatter and its PIN prompt to standard error,
//!   turning the terminal's echo off around the read (`dialoguer::Password`, via
//!   `console`), asks once, and ends with `Error: Invalid PIN (N tries remaining
//!   before it is blocked)` when the card refuses it. Otherwise it instructs the
//!   operator to touch the card and writes the identity block to standard output
//!   — six metadata comments, one of which names the recipient, then the stub
//!   line (`src/util.rs`, `src/key.rs`, `i18n/en-US/age_plugin_yubikey.ftl`).
//! - `secret-tool store --label=<l> <attr> <value>` reads the secret from
//!   standard input; `keepassxc-cli add --password-prompt <db> <entry>` reads the
//!   database password and then the entry's from standard input.
//!
//! # How a role is chosen
//!
//! By the shape of the argument vector, not by a variable. All four tools are
//! this one binary and safix invokes them with one environment, so a variable
//! naming the role could only ever name one of them; and the shapes are disjoint
//! anyway, on the word each vector opens with: `list` and `--device` are
//! `ykman`'s, `--generate` is the plugin's, `store` and `lookup` are the secret
//! service's, and `add` is the store's. The word rather than its presence
//! anywhere, because `ykman piv access change-management-key --protect
//! --generate` carries `--generate` too and is not the plugin.
//!
//! # What each role records
//!
//! Every invocation's argument vector and every invocation's environment, which
//! together are the two channels a process listing can read — so a test can say
//! unconditionally that no credential travelled either, on any path. Every answer
//! given to a hidden prompt, which is where the credentials do travel and is
//! therefore the only place a test can observe a value safix generated. Every
//! value that arrived on standard input, so a test can assert what reached a store
//! and by which channel. And, for the generator, whether its three streams were
//! terminals — which is the one thing the prompt claim cannot be made without.

use std::io::{Read as _, Write as _};

/// Where every role records what it saw.
const SPOOL: &str = "SAFIX_CARD_STUB_SPOOL";

/// The serials `ykman list --serials` answers with, space-separated.
const SERIALS: &str = "SAFIX_CARD_STUB_SERIALS";

/// `provisioned` for a card whose access somebody else set, `legacy` for one
/// older than firmware 5.3, which reports no defaults.
const STATE: &str = "SAFIX_CARD_STUB_STATE";

/// The release `--version` reports; unset is 0.5.1.
const PLUGIN_VERSION: &str = "SAFIX_CARD_STUB_PLUGIN_VERSION";

/// The card change after which the run is killed: `change-management-key`,
/// `change-puk`, `change-pin` or `generate`.
const DIE_AFTER: &str = "SAFIX_CARD_STUB_DIE_AFTER";
/// Set to answer `piv keys info` as firmware before 5.3 does: not at all.
const OLD_FIRMWARE: &str = "SAFIX_CARD_STUB_OLD_FIRMWARE";

/// The published factory management key, the only one this card accepts.
const FACTORY_MANAGEMENT_KEY: &str = "010203040506070801020304050607080102030405060708";

/// Set to make `ykman list` report no smartcard service at all.
const NO_PCSCD: &str = "SAFIX_CARD_STUB_NO_PCSCD";

/// A subcommand word this invocation refuses, for the refusal drills.
const REFUSES: &str = "SAFIX_CARD_STUB_REFUSES";

/// A `ykman` subcommand that asks one prompt more than it needs.
///
/// How the bounded-answer drill is run at the `ykman` boundary: the wrapper is
/// told to answer a fixed number of prompts, and this makes the tool ask one
/// more. A run that answered whatever it was asked would sail past it.
const EXTRA_PROMPT: &str = "SAFIX_CARD_STUB_EXTRA_PROMPT";

/// The recipient the generator prints, which the fixture chose.
const RECIPIENT: &str = "SAFIX_CARD_STUB_RECIPIENT";

/// The PIN the generator accepts, when a test names one.
///
/// The card's own PIN takes precedence once the stub has changed it, so a
/// generation under a PIN other than the one custody holds is refused. Unset,
/// and on a card whose PIN somebody else set, the first answer is accepted.
/// Set to something safix cannot have generated, it makes the generator end
/// with the plugin's wrong-PIN error, which is how the one-attempt claim is
/// drilled.
const EXPECTED_PIN: &str = "SAFIX_CARD_STUB_EXPECTED_PIN";

/// Milliseconds each hidden read holds the terminal dark after the answer
/// arrives, before restoring echo and moving on.
///
/// A tool starved of CPU, or one restoring the terminal through a subprocess,
/// looks exactly like this from the wrapper's side: the answer is consumed but
/// the echo stays off past the wrapper's polling interval. The drill that sets
/// it proves the wrapper does not mistake that gap for a second prompt.
const SLOW_READ_MS: &str = "SAFIX_CARD_STUB_SLOW_READ_MS";

/// Prompt on `/dev/tty` when it opens, and on standard error and standard
/// input only when it does not.
///
/// What Python's `getpass` does, and so what `ykman` does for every hidden
/// prompt: the prompt goes to whatever terminal controls the tool's session,
/// which is the wrapper's only when the wrapper made it so.
const PROMPT_ON_TTY: &str = "SAFIX_CARD_STUB_PROMPT_ON_TTY";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    // Read out of this process rather than out of `/proc`, so the claim is made
    // the same way on every platform. One line per invocation, with the
    // separators spelled, so a test can scope a reading to one tool's own run.
    let environ: Vec<String> = std::env::vars()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    record(
        "environ",
        &format!("[{}] {}", arguments.join(" "), environ.join(" ")),
    );

    // Asserted here rather than in a test, because a stub that quietly performed
    // an OTP command would make every test that greps for one pass. There is no
    // role under which this file writes an OTP slot.
    if arguments.iter().any(|word| word == "otp") {
        refuse("the OTP applet was named, and no path may name it");
    }

    match arguments.first().map(String::as_str).unwrap_or_default() {
        "--generate" => plugin(&arguments),
        "--identity" => existing_identity(&arguments),
        "--version" => {
            let version = named(PLUGIN_VERSION).unwrap_or_else(|| String::from("0.5.1"));
            println!("age-plugin-yubikey {version}");
            std::process::exit(0);
        }
        "list" | "--device" => ykman(&arguments),
        "store" | "lookup" => secret_tool(&arguments),
        "add" | "edit" | "show" | "mkdir" | "ls" => keepassxc(&arguments),
        other => refuse(&format!("no card-stub role answers `{other}`")),
    }
}

/// What the modelled card holds, one word a line: `pin=<value>` and
/// `puk=<value>` once changed, `key-protected`, and `slot-<n>` per occupied
/// retired slot.
///
/// Kept in the spool so it outlives the invocation that changed it, which is
/// what lets a test stop a run after one change and see the next run find it.
fn card_state(serial: &str) -> Vec<String> {
    match std::fs::read_to_string(spool().join(format!("card-{serial}"))) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(_) if named(STATE).as_deref() == Some("provisioned") => vec![
            String::from("pin=provisioned-elsewhere"),
            String::from("puk=provisioned-elsewhere"),
            String::from("key-protected"),
        ],
        Err(_) => Vec::new(),
    }
}

/// One word onto the card's state, replacing a word of the same key.
fn mark(serial: &str, word: &str) {
    let key = word.split('=').next().unwrap_or(word);
    let mut words: Vec<String> = card_state(serial)
        .into_iter()
        .filter(|held| held.split('=').next() != Some(key))
        .collect();
    words.push(word.to_owned());
    let mut text = words.join("\n");
    text.push('\n');
    let _ = std::fs::write(spool().join(format!("card-{serial}")), text);
}

/// The value the card holds for `key`, when it was changed.
fn holds(serial: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    card_state(serial)
        .iter()
        .find_map(|word| word.strip_prefix(&prefix).map(str::to_owned))
}

/// Stop the safix run that invoked this, without letting it clean up, after a
/// change the card has taken.
///
/// The tools are exec'd by safix or by its session leader, which execs too, so
/// the parent is the run itself. `kill -9` rather than an exit status, because
/// what is drilled is a run that never gets to say anything more.
fn die_after(step: &str) {
    if named(DIE_AFTER).as_deref() != Some(step) {
        return;
    }
    let parent = std::os::unix::process::parent_id().to_string();
    let _ = std::process::Command::new("kill")
        .args(["-9", &parent])
        .status();
    std::process::exit(1);
}

/// Enumerate cards, report one's state, or set its access.
fn ykman(arguments: &[String]) -> ! {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if let Some(word) = named(REFUSES)
        && words.contains(&word.as_str())
    {
        refuse(&format!(
            "Error: ykman refused {word}, for a reason of its own"
        ));
    }

    match words.as_slice() {
        ["list", "--serials"] => {
            if named(NO_PCSCD).is_some() {
                refuse("Error: PCSC not available. Make sure pcscd is running.");
            }
            for serial in named(SERIALS).unwrap_or_default().split_whitespace() {
                println!("{serial}");
            }
            std::process::exit(0);
        }
        ["--device", serial, "piv", "keys", "info", slot] => {
            record("key-info", &format!("{serial} {slot}"));
            if named(OLD_FIRMWARE).is_some() {
                refuse("Error: This action requires YubiKey 5.3.0 or later");
            }
            let retired = u8::from_str_radix(slot, 16)
                .ok()
                .and_then(|id| id.checked_sub(0x81))
                .unwrap_or(0);
            let state = card_state(serial);
            let holds = |word: String| state.contains(&word);
            if holds(format!("slot-{retired}")) || holds(format!("key-{retired}")) {
                println!("Key slot:               {slot}");
                println!("Algorithm:              ECCP256");
                println!("Origin:                 GENERATED");
                std::process::exit(0);
            }
            refuse(&format!("Error: No key stored in slot RETIRED{retired}."));
        }
        ["--device", serial, "piv", "info"] => {
            piv_info(serial);
            record("state-asked", serial);
            std::process::exit(0);
        }
        [
            "--device",
            serial,
            "piv",
            "access",
            "change-pin",
            "-P",
            current,
        ] => {
            changed("pin", serial, current);
        }
        [
            "--device",
            serial,
            "piv",
            "access",
            "change-puk",
            "-p",
            current,
        ] => {
            changed("puk", serial, current);
        }
        [
            "--device",
            serial,
            "piv",
            "access",
            "change-management-key",
            "--protect",
            "--generate",
            "-m",
            key,
            "-P",
            pin,
            "-f",
        ] => {
            // No prompt at all: the current key and the factory PIN are both
            // public, and a card that holds anything else refuses them the way
            // the real one would, spending a retry the run never meant to.
            let state = card_state(serial);
            if *key != FACTORY_MANAGEMENT_KEY || state.iter().any(|word| word == "key-protected") {
                refuse("Error: Authentication with management key failed.");
            }
            if *pin != "123456" || holds(serial, "pin").is_some() {
                refuse("Error: PIN verification failed, 2 tries left.");
            }
            mark(serial, "key-protected");
            record("management-key", &format!("{serial} protected"));
            die_after("change-management-key");
            std::process::exit(0);
        }
        other => refuse(&format!(
            "ykman: unrecognized arguments: {}",
            other.join(" ")
        )),
    }
}

/// `piv info`, in the order and wording `ykman` 5.9.2's `get_piv_info` prints.
///
/// The dictionary first, then a warning per default still in use, then where
/// the management key is held, then the objects and the occupied slots. A card
/// older than firmware 5.3 reports no defaults at all, which `legacy` models.
fn piv_info(serial: &str) {
    let state = card_state(serial);
    let legacy = named(STATE).as_deref() == Some("legacy");
    let protected = state.iter().any(|word| word == "key-protected");
    println!("PIV version:              5.4.3");
    println!("PIN tries remaining:      3/3");
    println!("PUK tries remaining:      3/3");
    println!("Management key algorithm: TDES");
    if !legacy {
        if holds(serial, "pin").is_none() {
            println!("WARNING: Using default PIN!");
        }
        if holds(serial, "puk").is_none() {
            println!("WARNING: Using default PUK!");
        }
        if !protected {
            println!("WARNING: Using default Management key!");
        }
    }
    if protected {
        println!("Management key is stored on the YubiKey, protected by PIN.");
    }
    println!("CHUID:                    No data available");
    println!("CCC:                      No data available");
    for slot in 1..=20_u8 {
        if state.iter().any(|word| *word == format!("slot-{slot}")) {
            println!("Slot {:X} (RETIRED{slot}):", 0x81_u8.saturating_add(slot));
            println!("  Private key type: ECCP256");
        }
    }
}

/// One credential changed, asking for the new value and then for it again.
///
/// The shape `click` gives `ykman piv access change-pin` and `change-puk` when
/// their `-n` option is omitted: the current value came in as an option, and the
/// new one is prompted for with a confirmation. Both prompts are hidden, and the
/// terminal's echo is turned off and restored around each read the way `getpass`
/// does it — which is the shape the wrapper answers on.
fn changed(what: &str, serial: &str, current: &str) -> ! {
    // The factory value is the only current value safix may submit, and only to
    // a card still holding it; anything else would be a guess, and a real card
    // would count it against the retries.
    let factory = if what == "pin" { "123456" } else { "12345678" };
    if current != factory || holds(serial, what).is_some() {
        refuse(&format!(
            "Error: {} verification failed, 2 tries left.",
            what.to_uppercase()
        ));
    }
    let new = ykman_prompt(&format!("Enter the new {}: ", what.to_uppercase()));
    let again = ykman_prompt("Repeat for confirmation: ");
    if new != again {
        refuse("Error: the two entries do not match");
    }
    // The drill: one prompt more than the wrapper is bounded to answer. It sits
    // after the confirmation so the run has already submitted what it meant to,
    // and the wrapper's refusal is what stops the rest.
    if extra_prompt_for(&format!("change-{what}")) {
        let _ = ykman_prompt(&format!("Enter the new {}: ", what.to_uppercase()));
    }
    mark(serial, &format!("{what}={new}"));
    record(what, &format!("{serial} {current} -> {new}"));
    die_after(&format!("change-{what}"));
    std::process::exit(0);
}

/// Whether a test asked this subcommand for one prompt more than it needs.
fn extra_prompt_for(subcommand: &str) -> bool {
    named(EXTRA_PROMPT).as_deref() == Some(subcommand)
}

/// One hidden prompt, recorded so a test can count what was answered.
fn ykman_prompt(prompt: &str) -> String {
    let answer = read_unechoed(prompt);
    record("ykman-prompt", &answer);
    answer
}

/// Print the identity already in one slot, as 0.5.1's `--identity --slot`
/// does: no PIN, no generation, and a refusal for a slot holding nothing.
fn existing_identity(arguments: &[String]) -> ! {
    let serial = following(arguments, "--serial").unwrap_or_default();
    let slot = following(arguments, "--slot").unwrap_or_default();
    record("identity-read", &format!("{serial} {slot}"));
    if !card_state(&serial)
        .iter()
        .any(|word| *word == format!("slot-{slot}"))
    {
        refuse(&format!(
            "Error: Slot {slot} does not contain an age identity"
        ));
    }
    let recipient = named(RECIPIENT).unwrap_or_default();
    println!("#       Serial: {serial}, Slot: {slot}");
    println!("#         Name: age identity");
    println!("#      Created: Mon, 17 Aug 2026 00:00:00 +0000");
    println!("#   PIN policy: once");
    println!("# Touch policy: always");
    println!("#    Recipient: {recipient}");
    println!(
        "AGE-PLUGIN-YUBIKEY-1{}",
        serial.trim_start_matches('0').to_uppercase()
    );
    std::process::exit(0);
}

/// Generate an identity, asking for the PIN on the terminal the way the real
/// plugin does.
fn plugin(arguments: &[String]) -> ! {
    if !arguments.iter().any(|word| word == "--generate") {
        refuse(&format!(
            "age-plugin-yubikey: unrecognized arguments: {}",
            arguments.join(" ")
        ));
    }
    record(
        "streams",
        &format!(
            "stdin={} stdout={} stderr={}",
            kind(std::io::stdin()),
            kind(std::io::stdout()),
            kind(std::io::stderr())
        ),
    );

    let serial = following(arguments, "--serial").unwrap_or_default();
    let name = following(arguments, "--name").unwrap_or_default();
    let pin_policy = following(arguments, "--pin-policy").unwrap_or_default();
    let touch_policy = following(arguments, "--touch-policy").unwrap_or_default();
    let occupied = |slot: u8| {
        card_state(&serial)
            .iter()
            .any(|word| *word == format!("slot-{slot}"))
    };
    let slot = match following(arguments, "--slot") {
        Some(asked) => asked.parse::<u8>().unwrap_or(0),
        None => (1..=20).find(|slot| !occupied(*slot)).unwrap_or(0),
    };
    if slot == 0 || occupied(slot) {
        refuse("Error: the requested slot is not empty");
    }

    eprintln!("🎲 Generating key...");
    // The card's own PIN once it was changed, the test's when it names one, and
    // otherwise whatever is answered.
    let expected = holds(&serial, "pin")
        .filter(|pin| pin != "provisioned-elsewhere")
        .or_else(|| named(EXPECTED_PIN));
    let asked = read_unechoed(&format!(
        "Enter PIN for YubiKey with serial {serial} (default is 123456): "
    ));
    record("pin-attempt", &asked);
    if expected.is_some_and(|wanted| wanted != asked) {
        // A release that asks again rather than ending, which the wrapper's
        // bound of one answer is what stops.
        if extra_prompt_for("generate") {
            let again = read_unechoed(&format!(
                "Enter PIN for YubiKey with serial {serial} (default is 123456): "
            ));
            record("pin-attempt", &again);
        }
        // 0.5.1's own wording for `Error::WrongPin`, from its en-US locale.
        refuse("Error: Invalid PIN (2 tries remaining before it is blocked)");
    }

    // The key is on the card before its certificate is: two card operations,
    // as 0.5.1's builder makes them.
    mark(&serial, &format!("key-{slot}"));
    die_after("generate-key");

    eprintln!();
    eprintln!("🔏 Generating certificate...");
    if touch_policy != "never" {
        eprintln!("👆 Please touch the YubiKey");
    }
    mark(&serial, &format!("slot-{slot}"));

    let recipient = named(RECIPIENT).unwrap_or_default();
    // Standard output is a pipe under the wrapper, which is what makes the real
    // plugin echo the recipient here as well; both are reproduced so a runtime
    // reading either finds it.
    eprintln!("Recipient: {recipient}");
    println!("#       Serial: {serial}, Slot: {slot}");
    println!("#         Name: {name}");
    println!("#      Created: Mon, 17 Aug 2026 00:00:00 +0000");
    println!("#   PIN policy: {pin_policy}");
    println!("# Touch policy: {touch_policy}");
    println!("#    Recipient: {recipient}");
    println!(
        "AGE-PLUGIN-YUBIKEY-1{}",
        serial.trim_start_matches('0').to_uppercase()
    );
    die_after("generate");
    std::process::exit(0);
}

/// A secret service that records the entry it was handed.
fn secret_tool(arguments: &[String]) -> ! {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["store", label, attribute, value] => {
            let secret = drained();
            record("service-entry", &format!("{label} {attribute} {value}"));
            store(&format!("service-{value}"), &secret);
            std::process::exit(0);
        }
        // The reachability probe, and the lookup a round-trip reads back with. An
        // entry that is not there exits non-zero with nothing on standard error,
        // which is what the probe distinguishes an unreachable service from.
        ["lookup", attribute, value] => {
            record("service-lookup", &format!("{attribute} {value}"));
            match retrieve(&format!("service-{value}")) {
                Some(secret) => {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&secret);
                    let _ = out.flush();
                    std::process::exit(0);
                }
                None => std::process::exit(1),
            }
        }
        other => {
            eprintln!("secret-tool: unrecognized arguments: {}", other.join(" "));
            std::process::exit(2);
        }
    }
}

/// A password store that records the two values it read from standard input.
///
/// Two shapes, and the first is matched exactly rather than parsed. `safix
/// enroll --store-database` writes one entry through the words [`enroll_write`]
/// recognizes, and what that path's checks read is the two values it fed; a
/// general parser would answer the same vector but would let a change to
/// enrollment's own invocation pass unnoticed. Everything `safix sync` sends
/// goes through the small database model after it.
fn keepassxc(arguments: &[String]) -> ! {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if let Some((database, entry)) = enroll_write(&words) {
        let fed = drained();
        let mut lines = fed.split(|byte| *byte == b'\n');
        let unlock = lines.next().unwrap_or_default().to_vec();
        let password = lines.next().unwrap_or_default().to_vec();
        record("store-entry", &format!("{database} {entry}"));
        store(&format!("unlock-{entry}"), &unlock);
        store(&format!("store-{entry}"), &password);
        std::process::exit(0);
    }
    database_model(&words);
}

/// Whether this argv is `safix enroll --store-database`'s one-shot write, and
/// if so, the database and the entry it names.
///
/// Matched by shape rather than parsed: `add`, an optional `-y <slot[:serial]>`
/// and an optional `-k <path>` in either order, then `--password-prompt`, the
/// database, and the entry — the exact shape `custody::keepassxc_arguments`
/// builds. A general parser would answer the same vector but would let a
/// change to that function's own argument order pass unnoticed here.
fn enroll_write<'a>(words: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let mut rest = words.strip_prefix(["add"].as_slice())?;
    while let ["-y" | "-k", _value, tail @ ..] = rest {
        rest = tail;
    }
    match rest {
        ["--password-prompt", database, entry] => Some((database, entry)),
        _ => None,
    }
}

/// Where the modelled database keeps its groups.
const GROUPS: &str = "kdbx-groups";

/// Where it keeps its entries.
const ENTRIES: &str = "kdbx-entries";

/// The database password a test says this database has.
const DB_PASSWORD: &str = "SAFIX_CARD_STUB_DB_PASSWORD";

/// A subcommand this invocation refuses, for the drills.
const STORE_REFUSES: &str = "SAFIX_CARD_STUB_STORE_REFUSES";

/// The verbs `safix sync` drives, against a database this file models.
///
/// Faithful to `keepassxc-cli` 2.7.12 in the four ways the runtime depends on,
/// each measured against a scratch database rather than assumed: a group must
/// exist before an entry can be added under it and `mkdir` creates one level; an
/// existing group and an existing entry are both refused; `ls -R -f` lists groups
/// with a trailing slash and entries without one; and `show -s -a Password`
/// prints the value followed by a newline of its own, while `add`/`edit -p` read
/// the value as one line and drop anything past the first newline.
fn database_model(words: &[&str]) -> ! {
    if let Some(refused) = named(STORE_REFUSES)
        && words.first() == Some(&refused.as_str())
    {
        refuse(&format!(
            "keepassxc-cli refused {refused}, for a reason of its own"
        ));
    }

    let verb = words.first().copied().unwrap_or_default();
    let flags: Vec<&str> = words
        .iter()
        .skip(1)
        .filter(|word| word.starts_with("--"))
        .copied()
        .collect();
    let declared = declared_fields(words);
    let entry = positionals(words).get(1).copied().unwrap_or_default();

    record("kdbx-argv", &words.join(" "));

    let fed = drained();
    let (unlock, value, truncated) = split_fed(&fed);
    if let Some(expected) = named(DB_PASSWORD)
        && expected.as_bytes() != unlock.as_slice()
    {
        refuse("Invalid credentials were provided, please try again.");
    }
    if truncated {
        record("kdbx-truncated", entry);
    }

    match verb {
        "ls" => list_everything(),
        "mkdir" => make_group(entry),
        "add" | "edit" => {
            if !flags.contains(&"--password-prompt") {
                refuse("keepassxc-cli: the value must arrive on standard input");
            }
            refuse_a_value_in_argv(entry, &declared, &value);
            write_entry(verb == "add", entry, &value, &declared);
        }
        "show" => match repeated_flag(words, "--attributes") {
            asked if asked.iter().all(|name| name == "Password") => show_entry(entry),
            asked => show_fields(entry, &asked),
        },
        other => {
            eprintln!("keepassxc-cli: unrecognized arguments: {other}");
            std::process::exit(2);
        }
    }
}

/// The three metadata fields this command carries in its argument vector, each
/// with the attribute name `show` answers it under.
///
/// The flags are `keepassxc-cli add --help`'s own and the attribute spellings
/// are `show`'s, which are deliberately different words for the same field:
/// `--username` writes what `UserName` reads back. The order is
/// `fields.nix`'s `fieldNames` order, which is the order every report uses.
const FIELDS: [(&str, &str); 3] = [
    ("--username", "UserName"),
    ("--url", "URL"),
    ("--notes", "Notes"),
];

/// What one invocation declared for each of [`FIELDS`], in that order.
type Declared = [Option<String>; 3];

/// The three fields this argument vector carries, declared or not.
fn declared_fields(words: &[&str]) -> Declared {
    [
        following_flag(words, "--username"),
        following_flag(words, "--url"),
        following_flag(words, "--notes"),
    ]
}

/// Every value given for one repeatable flag, in the order they were given.
///
/// `show -a UserName -a URL` asks for two attributes and expects two lines
/// back, so the repetition is what the answer's own order comes from.
fn repeated_flag(words: &[&str], flag: &str) -> Vec<String> {
    let mut asked = Vec::new();
    let mut rest = words;
    while let Some((first, tail)) = rest.split_first() {
        if *first == flag
            && let Some(value) = tail.first()
        {
            asked.push((*value).to_owned());
        }
        rest = tail;
    }
    asked
}

/// The stub's own half of "no value travels an argument vector".
///
/// A field whose value is the entry's own password — the one just fed on
/// standard input, or the one the entry already holds — means a secret reached
/// argv, which is what `keepassxc-sync`'s store-not-a-keyring requirement
/// forbids. Refused loudly rather than recorded, so the claim cannot pass by a
/// test forgetting to read a record.
fn refuse_a_value_in_argv(entry: &str, declared: &Declared, value: &[u8]) {
    let held = retrieve(&kdbx_key(entry)).unwrap_or_default();
    for ((flag, _), declared) in FIELDS.iter().zip(declared.iter()) {
        let Some(declared) = declared else {
            continue;
        };
        let carried = (!value.is_empty() && declared.as_bytes() == value)
            || (!held.is_empty() && declared.as_bytes() == held.as_slice());
        if carried {
            refuse(&format!(
                "keepassxc-cli: {flag} carried the value of {entry} in an argument vector"
            ));
        }
    }
}

/// The words that are neither the verb, a flag, nor a flag's value.
///
/// The database comes first and the entry or the group second, which is the shape
/// every one of these commands takes. Four of the flags carry a value, and
/// skipping it is what keeps `Password` from being read as an entry path.
fn positionals<'a>(words: &'a [&'a str]) -> Vec<&'a str> {
    let mut positional: Vec<&str> = Vec::new();
    let mut rest = words.get(1..).unwrap_or_default();
    while let Some((first, tail)) = rest.split_first() {
        if ["--username", "--url", "--notes", "--attributes"].contains(first) {
            rest = tail.get(1..).unwrap_or_default();
            continue;
        }
        if first.starts_with("--") {
            rest = tail;
            continue;
        }
        positional.push(first);
        rest = tail;
    }
    positional
}

/// Every group with a trailing slash and every entry without one.
fn list_everything() -> ! {
    let groups = read_list(GROUPS);
    let entries = read_list(ENTRIES);
    // The marker the real command prints instead of nothing, which the runtime
    // skips. Reproduced so that the skip is exercised here as well as by
    // `store_cli.rs`: a stub that printed nothing would leave the one line the
    // runtime has to ignore untested against the model.
    if groups.is_empty() && entries.is_empty() {
        println!("[empty]");
        std::process::exit(0);
    }
    for group in groups {
        println!("{group}/");
    }
    for line in entries {
        if let Some(name) = line.split('\t').next() {
            println!("{name}");
        }
    }
    std::process::exit(0)
}

/// One group, refusing an existing one and one whose parent is absent.
fn make_group(group: &str) -> ! {
    let mut groups = read_list(GROUPS);
    if groups.iter().any(|held| held == group) {
        refuse(&format!("Group {group} already exists!"));
    }
    if let Some((parent, _)) = group.rsplit_once('/')
        && !groups.iter().any(|held| held == parent)
    {
        refuse(&format!("Group {parent} not found."));
    }
    groups.push(group.to_owned());
    write_list(GROUPS, &groups);
    std::process::exit(0)
}

/// One entry's value and its declared fields, added where there is none and
/// edited where there is.
///
/// A field the invocation does not name is left as the entry held it, which is
/// what `edit` does: writing an entry's value says nothing about its URL.
fn write_entry(adding: bool, entry: &str, value: &[u8], declared: &Declared) -> ! {
    let mut entries = read_list(ENTRIES);
    let prefix = format!("{entry}\t");
    let held = entries.iter().position(|line| line.starts_with(&prefix));
    if adding {
        if held.is_some() {
            refuse(&format!("Could not create entry with path {entry}."));
        }
        if let Some((group, _)) = entry.rsplit_once('/')
            && !read_list(GROUPS).iter().any(|had| had == group)
        {
            refuse(&format!("Could not create entry with path {entry}."));
        }
        entries.push(record_of(entry, &fields_of(None, declared)));
    } else {
        let Some(at) = held else {
            refuse(&format!("Could not find entry with path {entry}."));
        };
        let existing = entries.get(at).cloned().unwrap_or_default();
        let merged = fields_of(Some(&existing), declared);
        if let Some(line) = entries.get_mut(at) {
            *line = record_of(entry, &merged);
        }
    }
    write_list(ENTRIES, &entries);
    store(&kdbx_key(entry), value);
    std::process::exit(0)
}

/// One entry's line in the model's own listing: the path, then the three fields
/// in [`FIELDS`] order, tab separated.
///
/// A tab rather than the space the single-username form used, because a note is
/// prose and a URL carries punctuation, and a separator a field may contain is
/// a separator that reads a field as two.
fn record_of(entry: &str, fields: &[String; 3]) -> String {
    format!("{entry}\t{}", fields.join("\t"))
}

/// One entry's three fields, as the record holds them with this invocation's
/// declarations applied on top.
fn fields_of(existing: Option<&str>, declared: &Declared) -> [String; 3] {
    let mut held = [String::new(), String::new(), String::new()];
    if let Some(line) = existing {
        for (slot, value) in held.iter_mut().zip(line.split('\t').skip(1)) {
            value.clone_into(slot);
        }
    }
    for (slot, value) in held.iter_mut().zip(declared.iter()) {
        if let Some(value) = value {
            slot.clone_from(value);
        }
    }
    held
}

/// One entry's value, with the newline the real command appends.
fn show_entry(entry: &str) -> ! {
    let entries = read_list(ENTRIES);
    if !entries
        .iter()
        .any(|line| line.starts_with(&format!("{entry}\t")))
    {
        refuse(&format!("Could not find entry with path {entry}."));
    }
    let held = retrieve(&kdbx_key(entry)).unwrap_or_default();
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&held);
    // The byte the runtime removes on the way back in.
    let _ = out.write_all(b"\n");
    let _ = out.flush();
    std::process::exit(0)
}

/// The named attributes, one per line in the order they were asked for.
///
/// An attribute the entry does not carry prints an empty line, which is what
/// the real command does over an unset field — so an empty line is an absent
/// field rather than an absent answer. No name outside [`FIELDS`] is answered,
/// `Password` included: the fields read never asks for it, and answering it
/// here would be the drill rather than the model.
fn show_fields(entry: &str, asked: &[String]) -> ! {
    let entries = read_list(ENTRIES);
    let prefix = format!("{entry}\t");
    let Some(line) = entries.iter().find(|line| line.starts_with(&prefix)) else {
        refuse(&format!("Could not find entry with path {entry}."));
    };
    let held = fields_of(Some(line), &[None, None, None]);
    let mut out = std::io::stdout().lock();
    for name in asked {
        let answer = FIELDS
            .iter()
            .zip(held.iter())
            .find_map(|((_, attribute), value)| (attribute == name).then_some(value.as_str()))
            .unwrap_or_default();
        let _ = writeln!(out, "{answer}");
    }
    let _ = out.flush();
    std::process::exit(0)
}

/// The database password, the value, and whether anything past the value's first
/// newline was dropped.
///
/// The real command reads each of the two as one line, so bytes after the second
/// newline reach the entry not at all. Reproduced rather than tolerated, because
/// the runtime's refusal of a value carrying a newline is what this is the other
/// half of.
fn split_fed(fed: &[u8]) -> (Vec<u8>, Vec<u8>, bool) {
    let mut lines = fed.splitn(2, |byte| *byte == b'\n');
    let unlock = lines.next().unwrap_or_default().to_vec();
    let rest = lines.next().unwrap_or_default();
    let mut past = rest.splitn(2, |byte| *byte == b'\n');
    let value = past.next().unwrap_or_default().to_vec();
    let truncated = past.next().is_some();
    (unlock, value, truncated)
}

/// Where one entry's value is filed in the spool.
fn kdbx_key(entry: &str) -> String {
    format!("kdbx-{}", entry.replace('/', "%"))
}

/// One list the model keeps, as lines.
fn read_list(name: &str) -> Vec<String> {
    std::fs::read_to_string(spool().join(name))
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn write_list(name: &str, lines: &[String]) {
    let mut sorted = lines.to_vec();
    sorted.sort();
    sorted.dedup();
    let _ = std::fs::create_dir_all(spool());
    let _ = std::fs::write(spool().join(name), sorted.join("\n") + "\n");
}

/// The value following a flag, when the flag is there.
fn following_flag(words: &[&str], flag: &str) -> Option<String> {
    words
        .iter()
        .position(|word| *word == flag)
        .and_then(|at| words.get(at.saturating_add(1)))
        .map(|value| (*value).to_owned())
}

/// One prompt on standard error with the terminal's echo off around the read,
/// which is the shape the wrapper answers on.
///
/// `stty` rather than a termios call of this file's own: the shape being
/// reproduced is what `console` does, and spelling it with the tool every unix
/// has keeps this stub from asserting anything about how the real one is written.
fn read_unechoed(prompt: &str) -> String {
    if named(PROMPT_ON_TTY).is_some()
        && let Some(answer) = read_unechoed_on_the_controlling_terminal(prompt)
    {
        return answer;
    }
    let _ = std::process::Command::new("stty").arg("-echo").status();
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if let Some(millis) = named(SLOW_READ_MS).and_then(|value| value.parse::<u64>().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
    }
    let _ = std::process::Command::new("stty").arg("echo").status();
    eprintln!();
    if read.is_err() {
        refuse("Error: could not read the PIN");
    }
    line.trim_end_matches(['\r', '\n']).to_owned()
}

/// One hidden read on `/dev/tty`, or `None` when this process has no
/// controlling terminal to open.
fn read_unechoed_on_the_controlling_terminal(prompt: &str) -> Option<String> {
    use rustix::fs::{Mode, OFlags, open};
    use std::io::BufRead as _;

    let terminal =
        std::fs::File::from(open("/dev/tty", OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).ok()?);
    let quiet = |setting: &str| {
        let _ = std::process::Command::new("stty")
            .arg(setting)
            .stdin(
                terminal
                    .try_clone()
                    .map_or_else(|_| std::process::Stdio::null(), Into::into),
            )
            .status();
    };
    quiet("-echo");
    let mut writer = &terminal;
    let _ = write!(writer, "{prompt}");
    let _ = writer.flush();
    let mut line = String::new();
    let read = std::io::BufReader::new(&terminal).read_line(&mut line);
    quiet("echo");
    let _ = writeln!(writer);
    if read.is_err() {
        refuse("Error: could not read the PIN");
    }
    Some(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Whether one of this process's streams is a terminal.
fn kind<F: std::os::fd::AsFd>(stream: F) -> &'static str {
    if rustix::termios::isatty(stream) {
        "terminal"
    } else {
        "pipe"
    }
}

/// The value following a flag in an argument vector.
fn following(arguments: &[String], flag: &str) -> Option<String> {
    arguments
        .iter()
        .position(|word| word == flag)
        .and_then(|at| arguments.get(at.saturating_add(1)))
        .cloned()
}

/// Everything on standard input.
fn drained() -> Vec<u8> {
    let mut fed = Vec::new();
    if std::io::stdin().lock().read_to_end(&mut fed).is_err() {
        refuse("could not read standard input");
    }
    fed
}

/// One stored value, hex-encoded.
///
/// Hex, which is not encryption and is not pretending to be, for the reason the
/// clan stub encodes its store: a plaintext credential written to a regular file
/// would make the value-pipe reading fail on this stub's behaviour rather than on
/// safix's.
fn store(name: &str, value: &[u8]) {
    use std::fmt::Write as _;
    let encoded = value.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    });
    let _ = std::fs::write(spool().join(name), encoded);
}

fn retrieve(name: &str) -> Option<Vec<u8>> {
    let text = std::fs::read_to_string(spool().join(name)).ok()?;
    let digits: Vec<char> = text.trim().chars().collect();
    digits
        .chunks(2)
        .map(|pair| {
            let text: String = pair.iter().collect();
            u8::from_str_radix(&text, 16).ok()
        })
        .collect()
}

fn spool() -> std::path::PathBuf {
    std::path::PathBuf::from(
        named(SPOOL).unwrap_or_else(|| refuse(&format!("{SPOOL} names no directory"))),
    )
}

fn named(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())
}

fn record(name: &str, line: &str) {
    let spool = spool();
    let _ = std::fs::create_dir_all(&spool);
    let path = spool.join(name);
    let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
    existing.push_str(line);
    existing.push('\n');
    let _ = std::fs::write(path, existing);
}

/// Refuse loudly: a stub that failed quietly would make a drill pass by not
/// running.
fn refuse(reason: &str) -> ! {
    eprintln!("{reason}");
    std::process::exit(1)
}
