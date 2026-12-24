//! What a run that may ask at the terminal does with the terminal, from its
//! first instruction to its last.
//!
//! Every verb that may show a hidden prompt holds echo off from the start of
//! the run, so keys typed while it evaluates are never shown; every visible
//! question has the operator's echo back for exactly as long as it reads; and
//! every answer is read only from what was typed after its question appeared,
//! so a return pressed early answers nothing. Each verb is driven on a
//! pseudo-terminal it claims as its controlling terminal, held at its first
//! evaluation by a `nix` that waits to be let go, which is how a key is typed
//! "early" without timing anything.
//!
//! The answers are read back through `get`, never through the writer that put
//! them there, and every expectation is a literal written here.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Held, Pick};
use serde_json::{Value, json};

/// How long a run is given before it is ended with `SIGTERM`, in seconds.
///
/// Longer than the harness's picker deadline: these runs create and commit
/// encrypted files, and an enrollment runs the card tools on a pseudo-terminal
/// of its own, so on a loaded machine the picker deadline ends them before
/// they reach the point under test. A run that hangs still ends.
const DEADLINE: &str = "180";

/// A script generator record with these prompts and this script.
fn prompted(script: &str, prompts: &Value) -> Value {
    json!({
        "script": script,
        "network": false,
        "runtimeInputs": ["coreutils"],
        "prompts": prompts,
        "dependencies": [], "files": {},
        "share": false, "validation": null, "description": null,
    })
}

/// One generator, `prompted`, whose value is its one hidden prompt's answer.
fn hidden_generator(fixture: &mut Fixture) {
    fixture.seed_generator(
        "prompted",
        ALICE_FILE,
        &[],
        &prompted(
            "cat \"$prompts/pass-phrase\" > \"$out/prompted\"",
            &json!({ "pass-phrase": { "type": "hidden", "description": "the fixture passphrase" } }),
        ),
    );
}

/// What `get` prints for one of alice's entries.
fn stored(fixture: &Fixture, name: &str) -> Vec<u8> {
    fixture
        .run(&["get", "alice", name])
        .expect_success("reading the stored value back")
        .stdout
}

// ── generate ───────────────────────────────────────────────────────────────

/// A value typed while `generate` evaluates is neither echoed nor taken as a
/// prompt's answer; what is stored is what was typed after the prompt.
///
/// Drill: removing the hold from `generate_command` puts `CANARY-early` on the
/// screen, and removing the discard before the hidden prompt stores it.
#[test]
fn generate_neither_echoes_nor_answers_with_keys_typed_while_it_evaluates() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    hidden_generator(&mut fixture);
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "alice"],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "CANARY-early\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["CANARY-typed\r"]],
        drawn_before: &[Some("passphrase): ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert!(
        !picked.drawn.contains("CANARY-early"),
        "a key typed while generate evaluated was echoed\n{}",
        picked.drawn
    );
    assert!(picked.restored, "the terminal was left without echo");
    assert_eq!(stored(&fixture, "prompted"), b"CANARY-typed");
}

/// A `^C` while `generate` evaluates, with echo already held off, exits 130
/// with echo back on.
#[test]
fn an_interrupt_while_generate_evaluates_restores_echo() {
    let mut fixture = Fixture::new();
    hidden_generator(&mut fixture);
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "alice"],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "\x03",
            reached: &|| nix.reached(),
            release: None,
        }),
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(130), "{}", picked.drawn);
    assert!(
        picked.restored,
        "an interrupt during the evaluation left the terminal without echo"
    );
}

/// A return and a `y` pressed while `generate --regenerate` evaluates answer
/// nothing: the confirmation waits for a key typed after it appeared, and a
/// bare return then declines.
///
/// Drill: removing the discard in `plain_line` lets the early `y` answer, the
/// cascade runs and commits, and both assertions on the head turn red.
#[test]
fn an_early_return_does_not_answer_the_regeneration_confirmation() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "base",
        ALICE_FILE,
        &[],
        &prompted("printf base > \"$out/base\"", &json!({})),
    );
    fixture.seed_generator(
        "derived",
        ALICE_FILE,
        &[],
        &json!({
            "script": "printf 'from-%s' \"$(cat \"$in/base/base\")\" > \"$out/derived\"",
            "network": false,
            "runtimeInputs": ["coreutils"],
            "prompts": {}, "dependencies": ["base"], "files": {},
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture
        .run(&["generate", "alice"])
        .expect_success("the first bulk run");
    let head = fixture.head();
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "--regenerate", "alice", "base"],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "y\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["\r"]],
        drawn_before: &[Some("[y/N] ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(
        picked.run.code,
        Some(1),
        "the confirmation was not declined by the return typed after it\n{}",
        picked.drawn
    );
    assert!(
        picked.drawn.contains("declined"),
        "the run did not say the cascade was declined\n{}",
        picked.drawn
    );
    assert_eq!(fixture.head(), head, "an early key ran the cascade");
    assert!(picked.restored, "the terminal was left without echo");
}

// ── multiline-hidden ───────────────────────────────────────────────────────

/// One generator, `pem`, whose value is its one `multiline-hidden` answer.
fn multiline_hidden_generator(fixture: &mut Fixture) {
    fixture.seed_generator(
        "pem",
        ALICE_FILE,
        &[],
        &prompted(
            "cat \"$prompts/key\" > \"$out/pem\"",
            &json!({ "key": { "type": "multiline-hidden", "description": "the fixture key" } }),
        ),
    );
}

/// A `multiline-hidden` answer is read twice without echo, each entry ended
/// by `^D`, and stored as the lines joined by newlines: the `^D` on a line of
/// its own adds no newline, and a `^D` after part of a line keeps that part.
///
/// Drill: keeping the final newline in `Secret::joined` turns the
/// stored-value assertion red. Echo is held off by the run as well as by the
/// prompt here, so removing the prompt's own silencing alone leaves this
/// green; the run's hold is drilled by the `generate` test above.
#[test]
fn a_multiline_hidden_answer_is_read_twice_unechoed_and_joined() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    multiline_hidden_generator(&mut fixture);
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "alice"],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "CANARY-early\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[
            &["CANARY-first\r", "CANARY-second\r", "\x04"],
            &["CANARY-first\r", "CANARY-second", "\x04"],
        ],
        drawn_before: &[
            Some("entered twice; end each entry with Ctrl-D:"),
            Some("key again, to confirm; end it with Ctrl-D:"),
        ],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    for typed in ["CANARY-early", "CANARY-first", "CANARY-second"] {
        assert!(
            !picked.drawn.contains(typed),
            "{typed} was echoed\n{}",
            picked.drawn
        );
    }
    assert!(picked.restored, "the terminal was left without echo");
    assert_eq!(stored(&fixture, "pem"), b"CANARY-first\nCANARY-second");
}

/// An empty line before the `^D` is how a value ending in a newline is
/// entered, and two entries that differ are refused with nothing written.
#[test]
fn a_multiline_hidden_value_may_end_in_a_newline_and_must_match() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    multiline_hidden_generator(&mut fixture);

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "alice"],
        prompts_on_terminal: true,
        keystrokes: &[&["one\r", "\r", "\x04"], &["one\r", "\r", "\x04"]],
        drawn_before: &[Some("end each entry with Ctrl-D:"), Some("to confirm")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stored(&fixture, "pem"), b"one\n");

    let head = fixture.head();
    let picked = fixture.pick(&Pick {
        arguments: &["generate", "--regenerate", "alice", "pem"],
        prompts_on_terminal: true,
        keystrokes: &[&["one\r", "\x04"], &["two\r", "\x04"]],
        drawn_before: &[Some("end each entry with Ctrl-D:"), Some("to confirm")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
    assert!(
        picked.drawn.contains("the two entries differ"),
        "{}",
        picked.drawn
    );
    assert_eq!(fixture.head(), head, "a mismatched entry was written");
    assert!(picked.restored, "the terminal was left without echo");
}

/// A `^C` in the middle of a `multiline-hidden` entry exits 130 with echo
/// back on.
#[test]
fn an_interrupt_inside_a_multiline_hidden_entry_restores_echo() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    multiline_hidden_generator(&mut fixture);

    let picked = fixture.pick(&Pick {
        arguments: &["generate", "alice"],
        prompts_on_terminal: true,
        keystrokes: &[&["half a line\r", "\x03"]],
        drawn_before: &[Some("end each entry with Ctrl-D:")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(130), "{}", picked.drawn);
    assert!(picked.restored, "the terminal was left without echo");
}

/// On a stream there is no `^D` to type and no second entry: the answer is the
/// lines up to one reading `EOF`, joined by newlines, so a prompt after it is
/// answered from the same stream.
#[test]
fn a_multiline_hidden_answer_is_fed_from_a_stream_as_lines_before_eof() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    let mut record = prompted(
        "cat \"$prompts/key\" > \"$out/pem\"; cat \"$prompts/label\" > \"$out/pem-label\"",
        &json!({
            "key": { "type": "multiline-hidden", "description": "the fixture key" },
            "label": { "type": "line", "description": "its label" },
        }),
    );
    record["files"] = json!({ "pem-label": { "secret": true } });
    fixture.seed_generator("pem", ALICE_FILE, &["pem-label"], &record);
    fixture.seed_output("pem-label", ALICE_FILE);

    // Prompts are asked in the order of their names: `key`, then `label`.
    fixture
        .run_with(
            &["generate", "alice"],
            "CANARY-a\nCANARY-b\nEOF\nCANARY-label\n",
        )
        .expect_success("two prompts fed from one stream");
    assert_eq!(stored(&fixture, "pem"), b"CANARY-a\nCANARY-b");
    assert_eq!(stored(&fixture, "pem-label"), b"CANARY-label");
}

// ── persist ────────────────────────────────────────────────────────────────

/// A persisted prompt is stored as the output of its own name, with no script
/// at all, and byte for byte.
///
/// No envelope is needed, so this runs where none applies: a generator with no
/// script runs nothing. Drill: dropping the copy in `mint` leaves `$out`
/// without the output and the run is refused as a script that wrote nothing.
#[test]
fn a_persisted_prompt_is_stored_without_a_script() {
    let mut fixture = Fixture::new();
    fixture.seed_generator(
        "token",
        ALICE_FILE,
        &[],
        &prompted(
            "",
            &json!({ "token": { "type": "line", "description": "the token", "persist": true } }),
        ),
    );
    fixture
        .run_with(&["generate", "alice"], "CANARY-persisted\n")
        .expect_success("a prompt persisted with no script");
    assert_eq!(stored(&fixture, "token"), b"CANARY-persisted");
}

/// A persisted output is in place before the script runs, so a script can
/// derive the rest of the outputs from it.
#[test]
fn a_persisted_output_is_in_place_before_the_script_runs() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    let mut record = prompted(
        "printf 'from-%s' \"$(cat \"$out/base\")\" > \"$out/base-derived\"",
        &json!({ "base": { "type": "hidden", "description": "the base", "persist": true } }),
    );
    record["files"] = json!({ "base-derived": { "secret": true } });
    fixture.seed_generator("base", ALICE_FILE, &["base-derived"], &record);
    fixture.seed_output("base-derived", ALICE_FILE);
    fixture
        .run_with(&["generate", "alice"], "CANARY-base\n")
        .expect_success("a persisted prompt beside a script");
    assert_eq!(stored(&fixture, "base"), b"CANARY-base");
    assert_eq!(stored(&fixture, "base-derived"), b"from-CANARY-base");
}

// ── rotate ─────────────────────────────────────────────────────────────────

/// `rotate` holds echo off from its start, as `generate` does: a key typed
/// while it evaluates is neither shown nor taken as the re-minted value.
#[test]
fn rotate_neither_echoes_nor_answers_with_keys_typed_while_it_evaluates() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    hidden_generator(&mut fixture);
    fixture
        .run_with(&["generate", "alice"], "CANARY-first\n")
        .expect_success("the first mint, fed from a stream");
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["rotate", "--yes", "alice", "prompted"],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "CANARY-early\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["CANARY-rotated\r"]],
        drawn_before: &[Some("passphrase): ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert!(
        !picked.drawn.contains("CANARY-early"),
        "a key typed while rotate evaluated was echoed\n{}",
        picked.drawn
    );
    assert!(picked.restored, "the terminal was left without echo");
    assert_eq!(stored(&fixture, "prompted"), b"CANARY-rotated");
}

/// A `^C` at the prompt of a held `rotate` exits 130 with the operator's echo,
/// not the held state, put back.
#[test]
fn an_interrupt_at_a_rotate_prompt_restores_echo() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    hidden_generator(&mut fixture);
    fixture
        .run_with(&["generate", "alice"], "CANARY-first\n")
        .expect_success("the first mint, fed from a stream");

    let picked = fixture.pick(&Pick {
        arguments: &["rotate", "--yes", "alice", "prompted"],
        prompts_on_terminal: true,
        keystrokes: &[&["\x03"]],
        drawn_before: &[Some("passphrase): ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(130), "{}", picked.drawn);
    assert!(picked.restored, "the terminal was left without echo");
}

// ── sync and audit ─────────────────────────────────────────────────────────

/// The database password the fixture's keepassxc stand-in accepts.
const UNLOCK: &str = "fixture-database-password";

/// A fixture with one push mapping to the keepassxc stand-in, and the
/// environment that reaches it.
fn keepassxc() -> (Fixture, Vec<(String, String)>) {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    fixture.seed_sync_mapping(
        "push",
        "safix-to-keepassxc",
        ("alice", "push-me"),
        "alice/pushed",
        json!({}),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "CANARY-value")
        .expect_success("seeding the safix side");
    let mut extra = fixture.store_env();
    extra.push(("SAFIX_CARD_STUB_DB_PASSWORD".to_owned(), UNLOCK.to_owned()));
    (fixture, extra)
}

/// `sync` and `audit` over the keepassxc target hold echo off from their start:
/// a key typed while they evaluate is neither shown nor taken as the database
/// password.
///
/// Drill: removing the hold from either verb puts `CANARY-early` on the
/// screen for that verb alone.
#[test]
fn sync_and_audit_neither_echo_nor_answer_with_keys_typed_while_they_evaluate() {
    let (fixture, extra) = keepassxc();
    for verb in ["sync", "audit"] {
        let nix = fixture.held_nix();
        let mut environment: Vec<(&str, &str)> = extra
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        environment.push(("SAFIX_NIX", nix.program.as_str()));
        let answer = format!("{UNLOCK}\r");

        let picked = fixture.pick(&Pick {
            arguments: &[verb, "keepassxc"],
            extra: &environment,
            prompts_on_terminal: true,
            held: Some(Held {
                keystrokes: "CANARY-early\r",
                reached: &|| nix.reached(),
                release: Some(&|| nix.release()),
            }),
            keystrokes: &[&[answer.as_str()]],
            drawn_before: &[Some("password: ")],
            interrupt: Some((DEADLINE, "TERM")),
            ..Pick::default()
        });
        assert_eq!(picked.run.code, Some(0), "{verb}\n{}", picked.drawn);
        assert!(
            !picked.drawn.contains("CANARY-early"),
            "a key typed while {verb} evaluated was echoed\n{}",
            picked.drawn
        );
        assert!(
            !picked.drawn.contains(UNLOCK),
            "{verb} echoed the database password\n{}",
            picked.drawn
        );
        assert!(picked.restored, "{verb} left the terminal without echo");
        nix.rearm();
    }
}

/// A `^C` while `sync` evaluates, and one at its password prompt, each exit 130
/// with echo back on.
#[test]
fn an_interrupt_at_each_stage_of_sync_restores_echo() {
    let (fixture, extra) = keepassxc();
    let nix = fixture.held_nix();
    let mut environment: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    environment.push(("SAFIX_NIX", nix.program.as_str()));

    let picked = fixture.pick(&Pick {
        arguments: &["sync", "keepassxc"],
        extra: &environment,
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "\x03",
            reached: &|| nix.reached(),
            release: None,
        }),
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(130), "{}", picked.drawn);
    assert!(
        picked.restored,
        "an interrupt while evaluating left echo off"
    );

    environment.pop();
    let picked = fixture.pick(&Pick {
        arguments: &["sync", "keepassxc"],
        extra: &environment,
        prompts_on_terminal: true,
        keystrokes: &[&["\x03"]],
        drawn_before: &[Some("password: ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(130), "{}", picked.drawn);
    assert!(picked.restored, "an interrupt at the prompt left echo off");
}

// ── enroll ─────────────────────────────────────────────────────────────────

/// The serial and recipient the card stand-in reports.
const SERIAL: &str = "31000001";
const CARD: &str = "age1yubikey1qfixturecard00000000000000000000000000000000000000000";

/// The environment that reaches the card stand-ins for one card.
fn card_environment(fixture: &Fixture) -> Vec<(String, String)> {
    let mut environment = fixture.card_env();
    environment.push(("SAFIX_CARD_STUB_SERIALS".to_owned(), SERIAL.to_owned()));
    environment.push(("SAFIX_CARD_STUB_RECIPIENT".to_owned(), CARD.to_owned()));
    environment
}

/// `enroll` holds echo off from its start: a key typed while it evaluates is
/// neither shown nor taken as the card's PIN.
#[test]
fn enroll_neither_echoes_nor_answers_with_keys_typed_while_it_evaluates() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let nix = fixture.held_nix();
    let mut environment = card_environment(&fixture);
    environment.push(("SAFIX_CARD_STUB_STATE".to_owned(), "provisioned".to_owned()));
    environment.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "87654321".to_owned(),
    ));
    environment.push(("SAFIX_NIX".to_owned(), nix.program.clone()));
    let environment: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();

    let picked = fixture.pick(&Pick {
        arguments: &["enroll", "alice", "--no-store-pin"],
        extra: &environment,
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "CANARY-early\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["87654321\r"]],
        drawn_before: &[Some("PIN: ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert!(
        !picked.drawn.contains("CANARY-early"),
        "a key typed while enroll evaluated was echoed\n{}",
        picked.drawn
    );
    assert!(
        !picked.drawn.contains("87654321"),
        "the PIN was echoed\n{}",
        picked.drawn
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").trim(),
        "87654321",
        "the card was answered with something other than the PIN typed after the prompt\n{}",
        picked.drawn
    );
    assert!(picked.restored, "the terminal was left without echo");
}

/// The enrollment hook reads the terminal as its standard input, so it runs
/// with the operator's echo rather than the held state, and the held state is
/// back once it has finished.
///
/// Drill: removing the lend around the hook makes the hook record `-echo`.
#[test]
fn the_enrollment_hook_gets_the_terminal_as_the_operator_had_it() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let repository = fixture.repo.clone();
    fixture.clan_flake_is(&repository);
    fixture.set_enroll_hook(Some("stty -a > enroll-hook-stty.txt\n"));
    let mut environment = card_environment(&fixture);
    environment.extend(fixture.clan_env());
    let environment: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();

    let picked = fixture.pick(&Pick {
        arguments: &["enroll", "alice"],
        extra: &environment,
        prompts_on_terminal: true,
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert!(
        fixture.exists("enroll-hook-stty.txt"),
        "the hook did not run; the run exited {:?}\n{}\n{}",
        picked.run.code,
        picked.run.stderr,
        picked.drawn
    );
    let modes = fixture.read("enroll-hook-stty.txt");
    assert!(
        modes.split_whitespace().any(|mode| mode == "echo"),
        "the hook ran with echo held off:\n{modes}\n{}",
        picked.drawn
    );
    assert!(picked.restored, "the terminal was left without echo");
}

// ── adduser ────────────────────────────────────────────────────────────────

/// A `y` and a return pressed while `adduser` evaluates do not approve the
/// scaffold: the confirmation reads only what is typed after it appeared.
///
/// `adduser` asks no hidden value, so it holds nothing and what is typed early
/// is echoed; what it owes is that the echoed keys answer nothing.
#[test]
fn an_early_yes_does_not_approve_a_scaffold() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let recipient = fixture.new_recipient();
    let nix = fixture.held_nix();

    let picked = fixture.pick(&Pick {
        arguments: &["adduser", "carol", &recipient],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "y\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["\r"]],
        drawn_before: &[Some("scaffold this? [y/N] ")],
        interrupt: Some((DEADLINE, "TERM")),
        ..Pick::default()
    });
    assert_eq!(
        picked.run.code,
        Some(1),
        "the scaffold was not declined by the return typed after the question\n{}",
        picked.drawn
    );
    assert!(
        !fixture.exists("safix/users/carol.nix"),
        "an early key approved the scaffold"
    );
    assert!(picked.restored, "the terminal's attributes moved");
}
