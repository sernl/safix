//! `safix sync setec` and `safix audit setec` against the stand-in
//! `tests/support/setec-stub.rs`, whose header says it was written from the
//! command's source and never compared with a running server.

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

fn store(mode: &str) -> Stubbed {
    let mut store = Stubbed::new(
        "setec",
        "safix-setec-stub",
        mode,
        &json!({ "name": "prod/web/token" }),
    );
    store.fixture.store_settings_are(
        "setec",
        json!({ "server": "https://secrets.example.ts.net" }),
    );
    store
}

fn secrets(store: &Stubbed) -> Value {
    serde_json::from_str(&store.recorded("secrets.json")).unwrap_or(Value::Null)
}

/// A push makes its version the one readers get and leaves the ones before it.
#[test]
fn a_push_activates_what_it_wrote_and_keeps_older_versions() {
    let store = store("safix-to-setec");
    store.safix_holds("first");
    store
        .sync()
        .expect_success("a first version")
        .says("updated");
    assert_eq!(store.recorded("mutations"), "put prod/web/token 1\n");
    store.safix_holds("  second\n");
    store
        .sync()
        .expect_success("a second version")
        .says("updated");
    store.sync().expect_success("a third run").says("unchanged");
    assert_eq!(
        store.recorded("mutations"),
        "put prod/web/token 1\nput prod/web/token 2\nactivate prod/web/token 2\n"
    );
    assert_eq!(
        secrets(&store)["prod/web/token"],
        json!({ "active": 2, "versions": [b"first", b"  second\n"] })
    );
    for line in store.recorded("argv").lines() {
        assert!(line.starts_with("-s https://secrets.example.ts.net "));
    }
}

/// A two-way mapping follows the active version, its record a secret of its own.
#[test]
fn a_two_way_mapping_follows_the_active_version() {
    let store = store("two-way");
    store.safix_holds("agreed");
    store.sync().expect_success("the first run").says("updated");
    let mut held = secrets(&store);
    let record = held["prod/web/token.safix-sync-state"]["versions"].to_string();
    let salted = json!([b"safix-sync-v2 "]).to_string();
    assert!(
        record.starts_with(salted.trim_end_matches(']')),
        "{record}"
    );
    held["prod/web/token"] = json!({ "active": 2, "versions": [b"agreed", b"moved"] });
    store.switch("secrets.json", &held.to_string());
    store.sync().expect_success("the second run").says("pulled");
    assert_eq!(store.held(), "moved");
}

/// A server that will not give the secret is never taken for one that has none.
#[test]
fn a_denied_read_is_refused_and_writes_nothing() {
    let store = store("backup");
    store.safix_holds("ours");
    store.switch("denied", "");
    store
        .sync()
        .expect_refusal("access denied")
        .says("access denied")
        .says("tailnet");
    assert_eq!(store.recorded("mutations"), "");
}

/// An absent secret under a pull, a value not kept and an undeclared server each
/// refuse.
#[test]
fn what_cannot_be_served_is_refused() {
    store("setec-to-safix")
        .sync()
        .expect_refusal("an absent secret")
        .says("prod/web/token");

    let lossy = store("safix-to-setec");
    lossy.safix_holds("whole");
    lossy.switch("lossy", "");
    lossy
        .sync()
        .expect_refusal("a lossy write")
        .says("did not give back the value");

    let mut undeclared = store("safix-to-setec");
    undeclared
        .fixture
        .store_settings_are("setec", json!({ "server": null }));
    undeclared
        .sync()
        .expect_refusal("no server")
        .says("no server is declared");
    assert_eq!(undeclared.recorded("argv"), "");
}
