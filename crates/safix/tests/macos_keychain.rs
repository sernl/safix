//! `safix sync macos-keychain` and `safix audit macos-keychain` against the
//! stand-in `tests/support/security-stub.rs`, whose header says it was written
//! from Apple's manual and source and never compared with a running macOS.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::stubbed::Stubbed;
use serde_json::{Value, json};

fn labelled(mode: &str, label: Option<&str>) -> Stubbed {
    let mut store = Stubbed::new(
        "macos-keychain",
        "safix-security-stub",
        mode,
        &json!({ "service": "grafana \"prod\"", "account": "alice", "label": label }),
    );
    let keychain = keychain(&store);
    std::fs::write(&keychain, "").unwrap();
    store
        .fixture
        .store_settings_are("macos-keychain", json!({ "keychain": keychain }));
    store
}

fn store(mode: &str) -> Stubbed {
    labelled(mode, None)
}

fn keychain(store: &Stubbed) -> String {
    store
        .fixture
        .work
        .join("login.keychain-db")
        .to_string_lossy()
        .into_owned()
}

fn items(store: &Stubbed) -> Vec<Value> {
    serde_json::from_str(&store.recorded("items.json")).unwrap_or_default()
}

fn item(store: &Stubbed, label: &str, password: &str) -> Value {
    json!({
        "account": "alice",
        "service": "grafana \"prod\"",
        "label": label,
        "keychain": keychain(store),
        "password": password.as_bytes(),
    })
}

/// Values of every shape cross on standard input, in hexadecimal, and come back
/// as they went; the process's only argument is `-i`.
#[test]
fn a_push_hands_security_the_value_on_standard_input() {
    let store = store("safix-to-macos-keychain");
    for value in [
        "plain-value",
        "first-of-two\nsecond-of-two\n",
        "say \"hi\" \\ caf\u{e9}",
        "0x41424344",
    ] {
        store.safix_holds(value);
        store.sync().expect_success(value).says("updated");
        assert_eq!(
            items(&store),
            [item(&store, "grafana \"prod\"", value)],
            "{value:?}"
        );
        store.sync().expect_success(value).says("unchanged");
    }
    for line in store.recorded("argv").lines() {
        assert!(
            line == "-i" || line.starts_with("find-generic-password "),
            "{line}"
        );
    }
}

/// A two-way mapping follows the person and keeps its record in an item of its
/// own; nothing is removed.
#[test]
fn a_two_way_mapping_follows_the_person() {
    let store = store("two-way");
    store.safix_holds("agreed");
    store.sync().expect_success("the first run").says("updated");
    let mut held = items(&store);
    assert_eq!(held.len(), 2);
    assert_eq!(
        held[1]["service"], "grafana \"prod\".safix-sync-state",
        "the record is an item of its own"
    );
    assert!(
        held[1]["password"]
            .to_string()
            .starts_with(json!(b"safix-sync-v2 ").to_string().trim_end_matches(']')),
        "{}",
        held[1]["password"]
    );
    held[0]["password"] = json!(b"moved");
    store.switch("items.json", &Value::from(held).to_string());
    store.sync().expect_success("the second run").says("pulled");
    assert_eq!(store.held(), "moved");
    assert_eq!(items(&store).len(), 2);
}

/// An item under another label is refused naming the label option, and updated
/// once the mapping declares it, its label kept.
#[test]
fn an_item_under_another_label_needs_it_declared() {
    let undeclared = store("safix-to-macos-keychain");
    let theirs = item(&undeclared, "Grafana", "theirs");
    undeclared.switch("items.json", &json!([theirs]).to_string());
    undeclared.safix_holds("ours");
    undeclared
        .sync()
        .expect_refusal("another label")
        .says("macosKeychain.label");
    assert_eq!(items(&undeclared), [theirs]);

    let declared = labelled("safix-to-macos-keychain", Some("Grafana"));
    let theirs = item(&declared, "Grafana", "theirs");
    declared.switch("items.json", &json!([theirs]).to_string());
    declared.safix_holds("ours");
    declared.sync().expect_success("the declared label");
    assert_eq!(items(&declared), [item(&declared, "Grafana", "ours")]);
}

/// A value whose command would not fit the tool's line buffer is refused before
/// the tool runs, where a split line would have run its tail as a command.
#[test]
fn a_value_too_long_for_one_command_is_refused() {
    let store = store("safix-to-macos-keychain");
    store.safix_holds(&"v".repeat(2100));
    store
        .sync()
        .expect_refusal("a long value")
        .says("4094 bytes");
    assert_eq!(store.recorded("mutations"), "");
    assert!(!store.recorded("argv").contains("-i"));
}

/// A locked keychain, an absent one, an absent item under a pull and a value not
/// kept each refuse.
#[test]
fn unusable_states_are_refused() {
    let locked = store("backup");
    locked.switch("locked", "");
    locked.safix_holds("ours");
    locked
        .sync()
        .expect_refusal("a locked keychain")
        .says("User interaction is not allowed")
        .says("security unlock-keychain");
    assert_eq!(locked.recorded("mutations"), "");

    let absent = store("safix-to-macos-keychain");
    std::fs::remove_file(keychain(&absent)).unwrap();
    absent
        .sync()
        .expect_refusal("no keychain")
        .says("no keychain file");
    assert_eq!(absent.recorded("argv"), "");

    store("macos-keychain-to-safix")
        .sync()
        .expect_refusal("an absent item")
        .says("account=alice");

    let lossy = store("safix-to-macos-keychain");
    lossy.switch("lossy", "");
    lossy.safix_holds("whole");
    lossy
        .sync()
        .expect_refusal("a lossy write")
        .says("did not give back the value");
}
