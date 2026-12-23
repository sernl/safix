//! A value written after somebody left a file is out of their reach.
//!
//! One sops document has one data key, wrapped once per recipient. Taking a
//! person out of a file's audience re-wraps that key to the people who remain,
//! and does not change it: `sops updatekeys` keeps the data key, and so does
//! `sops set`. Whoever left still holds the key, unwrapped with their own
//! identity from any commit in which the file named them. Laying that commit's
//! `sops` metadata over the current file's values and decrypting with
//! `--ignore-mac` is all it takes to read a value written today under that key.
//!
//! These tests play that person. Each one fixtures a shared file that named
//! carol, takes carol out of its audience, writes a new value the way an
//! operator would, and then attacks the current ciphertext with carol's kept
//! identity and the metadata of the commit before her removal.
//!
//! Two ways of taking her out are fixtured, because they differ in what the
//! tree says afterwards. `safix fix` is the current one, and replaces the data
//! key at the narrowing. A plain `sops updatekeys` is what `safix fix` did up
//! to 0.6.0, and leaves a file whose data key predates the narrowing with
//! nothing in the working tree to say so; the verbs that write a new value have
//! to replace the data key there themselves.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};
use std::process::Command;

use harness::{Fixture, SHARED_FILE};
use serde_json::json;

/// The value every leaver test writes after carol is gone.
const AFTER: &str = "minted-after-carol-left";

/// A generator whose every run mints a value no earlier run produced.
fn mints(name: &str) -> serde_json::Value {
    json!({
        "script": format!("openssl rand -hex 16 > \"$out/{name}\""),
        "network": false,
        "runtimeInputs": ["openssl"],
        "prompts": {}, "dependencies": [], "files": {},
        "share": false, "validation": null, "description": null,
    })
}

/// How carol is taken out of the file's audience.
#[derive(Clone, Copy)]
enum Removal {
    /// `safix fix`, as it runs now.
    Fix,
    /// A bare `sops updatekeys`, which is what `safix fix` ran up to 0.6.0.
    EarlierVersion,
}

/// A shared file carol could open, with carol taken out of it since.
struct Departed {
    fixture: Fixture,
    /// carol's identity, which she keeps after leaving.
    identity: PathBuf,
    /// The last commit in which the file named carol.
    while_present: String,
}

/// alice, bob and carol on one shared file holding `wifi-psk` and `rotating`,
/// committed; then carol out of the audience, by `removal`, committed.
fn carol_departed(removal: Removal) -> Departed {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    let (carol, identity) = fixture.new_identity("carol");
    fixture.declare_person("carol", &carol);
    let alice = fixture.alice.clone();
    let bob = fixture.bob.clone();
    fixture.seed_generator("rotating", SHARED_FILE, &[], &mints("rotating"));

    fixture.set_audience(
        SHARED_FILE,
        &["alice", "bob", "carol"],
        &[&alice, &bob, &carol],
    );
    fixture.encrypt_to(
        SHARED_FILE,
        &[&alice, &bob, &carol],
        "wifi-psk: read-while-carol-was-here\nrotating: generated-while-carol-was-here\n",
    );
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "fixture: a file carol can open"]);
    let while_present = fixture.head();
    assert_eq!(
        read_as(&fixture, &identity, &while_present, "wifi-psk").as_deref(),
        Some("read-while-carol-was-here"),
        "carol's identity does not open the file that names her, so no later refusal means anything"
    );

    fixture.set_audience(SHARED_FILE, &["alice", "bob"], &[&alice, &bob]);
    fixture.write_policy_agreeing(&["alice", "bob"]);
    fixture.git(&["add", "-A"]);
    fixture.git(&[
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "fixture: carol leaves the audience",
    ]);
    match removal {
        Removal::Fix => {
            fixture
                .run(&["fix", "--yes"])
                .expect_success("fix over a narrowed audience");
        }
        Removal::EarlierVersion => fixture.updatekeys(SHARED_FILE),
    }
    assert!(
        !fixture.read(SHARED_FILE).contains(&carol),
        "the file still names carol after her removal:\n{}",
        fixture.read(SHARED_FILE)
    );
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "fixture: converge"]);

    Departed {
        fixture,
        identity,
        while_present,
    }
}

/// What carol reads of `key` in the current file, using the metadata of the
/// file at `revision` and her own identity, or `None` when sops cannot decrypt
/// it.
fn read_as(fixture: &Fixture, identity: &Path, revision: &str, key: &str) -> Option<String> {
    let current = fixture.read(SHARED_FILE);
    let old = fixture.git(&["show", &format!("{revision}:{SHARED_FILE}")]);
    forge_and_read(fixture, identity, &current, &old, key)
}

/// The attack itself: the current values under the old version's `sops`
/// block, which carries carol's wrapping of the data key, decrypted with the
/// MAC check switched off because the MAC is over the old values.
fn forge_and_read(
    fixture: &Fixture,
    identity: &Path,
    current: &str,
    old: &str,
    key: &str,
) -> Option<String> {
    let values = &current[..current.find("\nsops:").expect("current metadata")];
    let metadata = &old[old.find("\nsops:").expect("old metadata")..];
    let forged = fixture.scratch_dir("attack").join("forged.yaml");
    std::fs::write(&forged, format!("{values}{metadata}\n")).unwrap();

    let output = Command::new("sops")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", fixture.scratch_dir("attack"))
        .env("SOPS_AGE_KEY_FILE", identity)
        .args([
            "--config",
            "/dev/null",
            "decrypt",
            "--ignore-mac",
            "--extract",
        ])
        .arg(format!("[\"{key}\"]"))
        .arg(&forged)
        .output()
        .unwrap();
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).unwrap())
}

/// carol cannot read `key`, which alice reads as `minted`.
fn out_of_reach(departed: &Departed, key: &str, minted: &str) {
    let fixture = &departed.fixture;
    assert_eq!(fixture.value(SHARED_FILE, key), minted);
    let read = read_as(fixture, &departed.identity, &departed.while_present, key);
    assert!(
        read.is_none(),
        "carol read the value written after she left, with the data key she unwrapped from {}: {read:?}",
        departed.while_present
    );
}

/// `fix` replaces the data key of a file whose recipients shrink, so even an
/// operator's own `sops set` afterwards writes under a key carol never held.
#[test]
fn fix_replaces_the_data_key_when_a_recipient_leaves() {
    let departed = carol_departed(Removal::Fix);
    let fixture = &departed.fixture;

    // The value carol read while she was there is still the one the file holds:
    // a new data key unreads nothing, and the attack now fails on it anyway,
    // which is what says the key changed rather than the value.
    out_of_reach(&departed, "wifi-psk", "read-while-carol-was-here");

    // A write that does not go through safix keeps the data key it finds,
    // which is the one fix minted.
    let written = Command::new("sops")
        .current_dir(&fixture.repo)
        .env("SOPS_AGE_KEY_FILE", fixture.work.join("age-key.txt"))
        .args([
            "set",
            SHARED_FILE,
            "[\"wifi-psk\"]",
            &format!("\"{AFTER}\""),
        ])
        .status()
        .unwrap();
    assert!(written.success(), "sops set refused");
    out_of_reach(&departed, "wifi-psk", AFTER);

    // A run that narrows nothing replaces nothing: the values' ciphertext is
    // where it was.
    fixture.git(&["commit", "-q", "-am", "fixture: a hand-written value"]);
    let before = fixture.ciphertext_lines(SHARED_FILE);
    fixture
        .run(&["fix", "--yes"])
        .expect_success("fix over an audience that already agrees");
    assert_eq!(
        fixture.ciphertext_lines(SHARED_FILE),
        before,
        "fix replaced the data key of a file nobody left"
    );
}

/// `set` replaces the data key it writes under, which reaches a file narrowed
/// by an earlier version.
#[test]
fn set_writes_out_of_reach_of_a_recipient_who_left_before_the_fix() {
    let departed = carol_departed(Removal::EarlierVersion);
    departed
        .fixture
        .set("alice", "wifi-psk", AFTER)
        .expect_success("setting a new value after carol left");
    out_of_reach(&departed, "wifi-psk", AFTER);
}

/// `generate --regenerate` does too.
#[test]
fn regenerate_writes_out_of_reach_of_a_recipient_who_left_before_the_fix() {
    if !harness::envelope_or_skip() {
        return;
    }
    let departed = carol_departed(Removal::EarlierVersion);
    departed
        .fixture
        .run(&["generate", "--regenerate", "alice", "rotating"])
        .expect_success("regenerating after carol left");
    let minted = departed.fixture.value(SHARED_FILE, "rotating");
    assert_ne!(minted, "generated-while-carol-was-here");
    out_of_reach(&departed, "rotating", &minted);
}

/// And `rotate`.
#[test]
fn rotate_writes_out_of_reach_of_a_recipient_who_left_before_the_fix() {
    if !harness::envelope_or_skip() {
        return;
    }
    let departed = carol_departed(Removal::EarlierVersion);
    departed
        .fixture
        .run(&["rotate", "--yes", "alice", "rotating"])
        .expect_success("rotating after carol left");
    let minted = departed.fixture.value(SHARED_FILE, "rotating");
    assert_ne!(minted, "generated-while-carol-was-here");
    out_of_reach(&departed, "rotating", &minted);
}

/// The vault layout takes the same two steps: `fix` re-wraps under the vault's
/// disposable rules and replaces the data key, and `set` writes under a key of
/// its own.
#[test]
fn a_vault_rooted_file_gets_a_new_data_key_at_the_narrowing_and_at_the_write() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    let vault = fixture.declare_vault();
    let root = vault.to_str().unwrap().to_owned();
    let env = [("SAFIX_VAULT_ROOT", root.as_str())];
    let (carol, identity) = fixture.new_identity("carol");
    let alice = fixture.alice.clone();
    let file = harness::ALICE_FILE;

    fixture.set_vault_rules(file, &[&alice, &carol]);
    fixture.set_audience(file, &["alice"], &[&alice, &carol]);
    fixture
        .run_env(
            &["set", "alice", "mail-password"],
            Some("read-while-carol-was-here"),
            &env,
        )
        .expect_success("a value carol can read");
    let while_present = fixture.vault_read(file);
    assert!(
        while_present.contains(&carol),
        "the fixture file does not name carol"
    );
    assert_eq!(
        forge_and_read(
            &fixture,
            &identity,
            &while_present,
            &while_present,
            "mail-password"
        )
        .as_deref(),
        Some("read-while-carol-was-here"),
        "carol's identity does not open the file that names her, so no later refusal means anything"
    );

    fixture.set_vault_rules(file, &[&alice]);
    fixture.set_audience(file, &["alice"], &[&alice]);
    fixture
        .run_env(&["fix", "--yes"], None, &env)
        .expect_success("fix over the narrowed vault file");
    let narrowed = fixture.vault_read(file);
    assert!(
        !narrowed.contains(&carol),
        "fix left carol on the vault file"
    );
    assert_eq!(
        forge_and_read(
            &fixture,
            &identity,
            &narrowed,
            &while_present,
            "mail-password"
        ),
        None,
        "carol's old data key still opens the vault file fix narrowed"
    );
    fixture.vault_git(&["add", "-A"]);
    fixture.vault_git(&["commit", "-q", "-m", "fixture: converge"]);

    fixture
        .run_env(&["set", "alice", "mail-password"], Some(AFTER), &env)
        .expect_success("a value written after carol left");
    assert_eq!(fixture.vault_value(file, "mail-password"), AFTER);
    let written = fixture.vault_read(file);
    assert_eq!(
        forge_and_read(
            &fixture,
            &identity,
            &written,
            &while_present,
            "mail-password"
        ),
        None,
        "carol read the value written after she left the vault file"
    );
}
