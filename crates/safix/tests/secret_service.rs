//! `safix sync secret-service` and `safix audit secret-service`, driven
//! against the modelled `secret-tool` and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; libsecret's
//! command is the stub `tests/support/secret-tool-stub.rs` models, whose header
//! says how its answers were measured. `secret_service_cli.rs` drives the same
//! runs through the real `secret-tool` against a keyring it starts on a private
//! session bus.
//!
//! `harness::refuse_a_real_keyring` is the structural guard: every run below
//! goes through [`Fixture::secret_service_env`], whose session bus is a socket
//! in the fixture's scratch directory that nothing listens on.
//!
//! Every expectation is asserted against a literal written in this file.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use harness::{ALICE_FILE, Fixture};
use serde_json::json;

/// Nothing to feed: the keyring's unlock is the desktop's, never safix's.
const NOTHING_TO_FEED: &str = "";

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// One item as the stub keeps it: label, attributes, value.
type Item = (String, BTreeMap<String, String>, Vec<u8>);

fn attributes(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Put items into the stubbed keyring without going through safix.
fn keyring_holds(spool: &Path, items: &[Item]) {
    std::fs::create_dir_all(spool).unwrap();
    let encoded: Vec<_> = items
        .iter()
        .map(|(label, attributes, value)| json!([label, attributes, hex(value)]))
        .collect();
    std::fs::write(
        spool.join("keyring.json"),
        serde_json::to_string(&encoded).unwrap(),
    )
    .unwrap();
}

/// Every item the stubbed keyring holds.
fn keyring(spool: &Path) -> Vec<Item> {
    let Ok(text) = std::fs::read_to_string(spool.join("keyring.json")) else {
        return Vec::new();
    };
    let held: Vec<(String, BTreeMap<String, String>, String)> =
        serde_json::from_str(&text).unwrap();
    held.into_iter()
        .map(|(label, attributes, value)| (label, attributes, unhex(&value)))
        .collect()
}

/// The lines the stub recorded under one name.
fn recorded(spool: &Path, name: &str) -> Vec<String> {
    std::fs::read_to_string(spool.join(name))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn switch(spool: &Path, name: &str) {
    std::fs::create_dir_all(spool).unwrap();
    std::fs::write(spool.join(name), "").unwrap();
}

/// The next `count` runs a counted switch governs misbehave.
fn next_runs(spool: &Path, name: &str, count: usize) {
    std::fs::create_dir_all(spool).unwrap();
    std::fs::write(spool.join(name), count.to_string()).unwrap();
}

/// A word the stub fails any invocation for carrying in its argument vector.
fn forbid(spool: &Path, words: &[&str]) {
    std::fs::create_dir_all(spool).unwrap();
    std::fs::write(spool.join("forbidden"), words.join("\n")).unwrap();
}

/// One mapping of each mode, and alice holding an entry for each.
fn declared() -> Fixture {
    let mut fixture = Fixture::new();
    for name in ["push-me", "pull-me", "both-ways", "back-me-up"] {
        fixture.seed_output(name, ALICE_FILE);
    }
    for (id, mode, name, service, label) in [
        (
            "push",
            "safix-to-secret-service",
            "push-me",
            "grafana",
            json!("Grafana (alice)"),
        ),
        (
            "pull",
            "secret-service-to-safix",
            "pull-me",
            "smtp",
            json!(null),
        ),
        ("both", "two-way", "both-ways", "matrix", json!(null)),
        ("copy", "backup", "back-me-up", "backup", json!(null)),
    ] {
        fixture.seed_store_mapping(
            "secret-service",
            id,
            mode,
            ("alice", name),
            &json!({ "attributes": { "service": service, "account": "alice" }, "label": label }),
            &json!({}),
        );
    }
    fixture
}

/// A push stores the value through standard input, under the declared
/// attributes and label, and the value is in no argument vector.
#[test]
fn a_push_stores_the_value_on_standard_input() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    forbid(&spool, &["safix-push-me"]);
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);

    fixture
        .run_with(&["set", "alice", "push-me"], "safix-push-me")
        .expect_success("seeding the safix side");

    let run = fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_success("a push into an absent item");
    run.says(
        "push  alice.push-me -> account=alice service=grafana  safix-to-secret-service  updated",
    );
    run.silent_about("safix-push-me");

    assert_eq!(
        keyring(&spool),
        vec![(
            "Grafana (alice)".to_owned(),
            attributes(&[("account", "alice"), ("service", "grafana")]),
            b"safix-push-me".to_vec(),
        )],
        "the keyring does not hold exactly the one item the push declares"
    );
    assert_eq!(
        recorded(&spool, "argv")
            .iter()
            .rev()
            .take(3)
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "lookup account alice service grafana",
            "lookup account alice service grafana",
            "store --label=Grafana (alice) account alice service grafana",
        ],
        "the write was not one store invocation, attributes as pairs, read back twice"
    );

    let again = fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_success("a second run");
    again.says("safix-to-secret-service  unchanged");
    assert_eq!(
        recorded(&spool, "mutations").len(),
        1,
        "an unchanged run wrote"
    );
}

/// A pull writes the item's value into safix byte for byte, a trailing newline
/// included, since `secret-tool` stores standard input to its end.
#[test]
fn a_pull_writes_the_items_value_into_safix() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    keyring_holds(
        &spool,
        &[(
            "smtp".to_owned(),
            attributes(&[("account", "alice"), ("service", "smtp")]),
            b"keyring-smtp\nsecond line".to_vec(),
        )],
    );
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-before-the-pull")
        .expect_success("seeding the entry a pull overwrites");

    let run = fixture
        .run_sync(&["sync", "secret-service", "pull"], NOTHING_TO_FEED, &extra)
        .expect_success("a pull from the keyring");
    run.says("pull  account=alice service=smtp -> alice.pull-me  secret-service-to-safix  pulled");
    run.silent_about("keyring-smtp");
    assert_eq!(
        fixture.value(ALICE_FILE, "pull-me"),
        "keyring-smtp\nsecond line",
        "safix did not converge to the item's value"
    );
}

/// A value the service failed to receive is stored again, and one that never
/// arrives is refused in the service's own words with nothing stored.
#[test]
fn a_push_whose_transfer_fails_is_made_again() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-push-me")
        .expect_success("seeding the safix side");

    next_runs(&spool, "failing-transfers", 100);
    let refused = fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a transfer that never succeeds");
    refused.says("transferred or encrypted in an invalid way");
    assert!(
        keyring(&spool).is_empty(),
        "a refused push stored something"
    );

    next_runs(&spool, "failing-transfers", 3);
    fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_success("a transfer that fails three times and then succeeds")
        .says("safix-to-secret-service  updated");
    assert_eq!(keyring(&spool)[0].2, b"safix-push-me");
}

/// A reading that comes back silent or garbled is never taken for the item's
/// value nor for its absence.
#[test]
fn a_pull_takes_only_a_value_two_readings_agree_on() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    keyring_holds(
        &spool,
        &[(
            "smtp".to_owned(),
            attributes(&[("account", "alice"), ("service", "smtp")]),
            b"keyring-smtp".to_vec(),
        )],
    );
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-before-the-pull")
        .expect_success("seeding the entry a pull overwrites");

    next_runs(&spool, "silent-lookups", 100);
    fixture
        .run_sync(&["sync", "secret-service", "pull"], NOTHING_TO_FEED, &extra)
        .expect_refusal("an item no lookup answers for");
    assert_eq!(
        fixture.value(ALICE_FILE, "pull-me"),
        "safix-before-the-pull"
    );

    next_runs(&spool, "silent-lookups", 1);
    next_runs(&spool, "garbled-lookups", 1);
    fixture
        .run_sync(&["sync", "secret-service", "pull"], NOTHING_TO_FEED, &extra)
        .expect_success("one silent reading, one garbled, then the value twice");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "keyring-smtp");
}

/// A backup never overwrites an item that holds a different value.
#[test]
fn a_backup_never_overwrites_a_differing_item() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    let theirs = (
        "the person's own".to_owned(),
        attributes(&[("account", "alice"), ("service", "backup")]),
        b"the-persons-own-value".to_vec(),
    );
    keyring_holds(&spool, std::slice::from_ref(&theirs));
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "back-me-up"], "safix-back-me-up")
        .expect_success("seeding the safix side");

    fixture.run_sync(&["sync", "secret-service", "copy"], NOTHING_TO_FEED, &extra);
    assert_eq!(
        keyring(&spool),
        vec![theirs],
        "a backup changed a differing item"
    );
    assert!(recorded(&spool, "mutations").is_empty(), "a backup wrote");
}

/// A two-way mapping remembers its agreement in a companion item carrying the
/// one reserved attribute, holding a digest rather than the value, and the next
/// run converges toward the side that changed.
#[test]
fn a_two_way_mapping_remembers_in_a_companion_item_holding_no_value() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "both-ways"], "safix-both-ways")
        .expect_success("seeding the safix side");

    fixture
        .run_sync(&["sync", "secret-service", "both"], NOTHING_TO_FEED, &extra)
        .expect_success("the first two-way run")
        .says("two-way  updated");

    let items = keyring(&spool);
    assert_eq!(
        items.len(),
        2,
        "the item and its companion, and nothing else"
    );
    let companion = items
        .iter()
        .find(|item| item.1.contains_key("safix-sync-state"))
        .expect("no companion item carries safix-sync-state");
    assert_eq!(
        companion.1,
        attributes(&[("safix-sync-state", "account=alice service=matrix")]),
        "the companion carries attributes beyond the one reserved"
    );
    let remembered = String::from_utf8_lossy(&companion.2);
    assert!(
        !remembered.contains("safix-both-ways"),
        "the companion item holds the value: {remembered}"
    );

    // The person changes the keyring's copy; the next run pulls it.
    let mut changed = items.clone();
    for item in &mut changed {
        if item.1.get("service").map(String::as_str) == Some("matrix") {
            item.2 = b"changed-in-the-keyring".to_vec();
        }
    }
    keyring_holds(&spool, &changed);
    fixture
        .run_sync(&["sync", "secret-service", "both"], NOTHING_TO_FEED, &extra)
        .expect_success("the second two-way run")
        .says("pulled");
    assert_eq!(
        fixture.value(ALICE_FILE, "both-ways"),
        "changed-in-the-keyring"
    );
}

/// A locked keyring refuses the mapping, names the command that asks the
/// desktop to unlock it, and writes nothing.
#[test]
fn a_locked_keyring_is_refused_naming_the_unlock_command() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    keyring_holds(
        &spool,
        &[(
            "grafana".to_owned(),
            attributes(&[("account", "alice"), ("service", "grafana")]),
            b"held-before".to_vec(),
        )],
    );
    switch(&spool, "locked");
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-push-me")
        .expect_success("seeding the safix side");

    let run = fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a push into a locked keyring");
    run.says("is locked");
    run.says("secret-tool search --unlock account alice service grafana");
    run.says("safix never unlocks a keyring");
    run.silent_about("is not in the keyring");
    assert!(
        recorded(&spool, "mutations").is_empty(),
        "a locked run wrote"
    );
}

/// Attributes matching more than one item refuse the mapping rather than pick.
#[test]
fn attributes_matching_several_items_are_refused() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    keyring_holds(
        &spool,
        &[
            (
                "one".to_owned(),
                attributes(&[("account", "alice"), ("service", "smtp"), ("host", "a")]),
                b"first-value".to_vec(),
            ),
            (
                "two".to_owned(),
                attributes(&[("account", "alice"), ("service", "smtp"), ("host", "b")]),
                b"second-value".to_vec(),
            ),
        ],
    );
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);

    let run = fixture
        .run_sync(&["sync", "secret-service", "pull"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a pull from an ambiguous address");
    run.says("match 2 items");
    run.says("secret-tool search --all account alice service smtp");
    run.silent_about("first-value");
    run.silent_about("second-value");
    assert!(
        recorded(&spool, "mutations").is_empty(),
        "an ambiguous run wrote"
    );
}

/// A write over an item carrying more attributes than declared is refused:
/// `secret-tool store` would add a second item beside it.
#[test]
fn a_write_over_an_item_with_more_attributes_is_refused() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    let theirs = (
        "grafana".to_owned(),
        attributes(&[
            ("account", "alice"),
            ("service", "grafana"),
            ("xdg:schema", "x"),
        ]),
        b"held-before".to_vec(),
    );
    keyring_holds(&spool, std::slice::from_ref(&theirs));
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-push-me")
        .expect_success("seeding the safix side");

    let run = fixture
        .run_sync(&["sync", "secret-service", "push"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a push over a wider item");
    run.says("also carries the attributes xdg:schema");
    assert_eq!(
        keyring(&spool),
        vec![theirs],
        "the wider item changed or gained a twin"
    );
}

/// No session bus refuses the whole run before any mapping is read.
#[test]
fn no_session_bus_refuses_before_any_mapping_is_read() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    switch(&spool, "unreachable");
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);

    let run = fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a run with no session bus");
    run.says("reached no Secret Service");
    run.says("Could not connect");
    assert_eq!(
        recorded(&spool, "argv"),
        vec!["search --all safix-sync-state safix-preflight".to_owned()],
        "the run went past the one opening question"
    );
}

#[test]
fn slow_mappings_keep_their_full_deadline_until_one_stops_answering() {
    let mut fixture = Fixture::new();
    for index in 0..200 {
        let name = format!("token-{index:03}");
        fixture.seed_output(&name, ALICE_FILE);
        fixture.seed_store_mapping(
            "secret-service",
            &name,
            "two-way",
            ("alice", &name),
            &json!({"attributes":{"account":name}, "label":null}),
            &json!({}),
        );
    }
    let spool = fixture.secret_service_spool();
    let extra = fixture.secret_service_env();
    let audit = || fixture.run_env(&["audit", "secret-service"], None, &borrowed(&extra));
    switch(&spool, "slow");
    audit().expect_success("two hundred unanswered addresses on a responsive service");
    let calls = recorded(&spool, "argv");
    assert!(calls.iter().any(|line| line.ends_with("account token-199")));
    switch(&spool, "silent-middle");
    let start = std::time::Instant::now();
    audit()
        .expect_refusal("a timeout halfway through audit")
        .says("within 5 seconds");
    let after = recorded(&spool, "argv");
    assert!(after.last().unwrap().ends_with("account token-100"));
    assert!(after.len() > calls.len() + 100);
    assert!(start.elapsed().as_secs() < 30);
}

/// A bus where nothing owns the Secret Service's name, on which `secret-tool`
/// waits forever, refuses at the opening question's deadline.
#[test]
fn a_bus_with_no_secret_service_refuses_at_the_deadline() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    switch(&spool, "no-service");
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);

    let started = std::time::Instant::now();
    let run = fixture
        .run_env(&["audit", "secret-service"], None, &extra)
        .expect_refusal("a run on a bus with no Secret Service");
    run.says("no Secret Service answered within 5 seconds");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(15),
        "the refusal waited far past its deadline"
    );
    assert_eq!(recorded(&spool, "argv").len(), 1, "a mapping was read");
}

/// Audit compares without writing anything.
#[test]
fn an_audit_writes_nothing() {
    let fixture = declared();
    let spool = fixture.secret_service_spool();
    keyring_holds(
        &spool,
        &[(
            "smtp".to_owned(),
            attributes(&[("account", "alice"), ("service", "smtp")]),
            b"keyring-smtp".to_vec(),
        )],
    );
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-differs")
        .expect_success("seeding the safix side");

    let run = fixture.run_sync(&["audit", "secret-service"], NOTHING_TO_FEED, &extra);
    run.silent_about("keyring-smtp");
    run.silent_about("safix-differs");
    assert!(recorded(&spool, "mutations").is_empty(), "an audit wrote");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-differs");
}

/// A field reaching the runtime despite evaluation is refused there too: an
/// item has nowhere private to carry one.
#[test]
fn a_declared_field_is_refused_at_run_time() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    fixture.seed_store_mapping(
        "secret-service",
        "push",
        "safix-to-secret-service",
        ("alice", "push-me"),
        &json!({ "attributes": { "service": "grafana" }, "label": null }),
        &json!({ "username": "alice@example.com" }),
    );
    let spool = fixture.secret_service_spool();
    let extra = fixture.secret_service_env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-push-me")
        .expect_success("seeding the safix side");

    let run = fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a field the target cannot carry");
    run.says("username");
    assert!(
        recorded(&spool, "mutations").is_empty(),
        "a refused field still wrote"
    );
}
