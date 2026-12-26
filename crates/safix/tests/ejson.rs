//! `safix sync ejson` and `safix audit ejson` against the stand-in
//! `tests/support/ejson-stub.rs`; `ejson_cli.rs` drives the real tool.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::stubbed::Stubbed;
use serde_json::json;

fn store(mode: &str, key: &str) -> Stubbed {
    let store = Stubbed::new(
        "ejson",
        "safix-ejson-stub",
        mode,
        &json!({ "file": "app.ejson", "key": key }),
    );
    store.fixture.write("app.ejson", "{}");
    store.switch(
        "document",
        r#"{"_public_key":"00","api":{"token":"pulled-value","hosts":["a","second"]},"other":"unrelated-value"}"#,
    );
    store
}

/// A pull takes one value, says none of the others, and decrypts once.
#[test]
fn a_pull_takes_one_value() {
    for (key, expected) in [("api/token", "pulled-value"), ("api/hosts/1", "second")] {
        let store = store("ejson-to-safix", key);
        store
            .sync()
            .expect_success(key)
            .says("pulled")
            .silent_about("pulled-value")
            .silent_about("unrelated-value");
        assert_eq!(store.held(), expected);
        assert_eq!(store.recorded("argv").lines().count(), 1, "one decryption");
        store
            .sync()
            .expect_success("a second run")
            .says("unchanged");
        assert_eq!(store.recorded("mutations"), "");
    }
}

/// An audit reports a difference without writing either side.
#[test]
fn an_audit_compares_and_writes_nothing() {
    let store = store("ejson-to-safix", "api/token");
    store.safix_holds("another");
    store.audit().says("diverged").silent_about("pulled-value");
    assert_eq!(store.held(), "another");
}

/// Every mode that would write is refused before ejson runs at all, a projection
/// evaluation should have refused included.
#[test]
fn a_mode_that_writes_is_refused_before_the_tool_runs() {
    for mode in ["safix-to-ejson", "two-way", "backup"] {
        let store = store(mode, "api/token");
        store.safix_holds("ours");
        store
            .sync()
            .expect_refusal(mode)
            .says(mode)
            .says("keeps the value off the disk");
        assert_eq!(store.recorded("argv"), "", "ejson ran for {mode}");
    }
}

/// A file ejson cannot decrypt, a key that is not one value, an absent key and
/// an absent file each refuse, and safix's value stays.
#[test]
fn what_ejson_cannot_give_is_refused() {
    let store_without_key = store("ejson-to-safix", "api/token");
    store_without_key.safix_holds("kept");
    store_without_key.switch("nokey", "");
    store_without_key
        .sync()
        .expect_refusal("no private key")
        .says("couldn't read key file")
        .says("flake.safix.ejson.keydir");
    assert_eq!(store_without_key.held(), "kept");

    store("ejson-to-safix", "api")
        .sync()
        .expect_refusal("a map")
        .says("does not end at one value");
    store("ejson-to-safix", "api/absent")
        .sync()
        .expect_refusal("an absent key")
        .says("app.ejson#api/absent");

    let store = store("ejson-to-safix", "api/token");
    std::fs::remove_file(store.fixture.repo.join("app.ejson")).unwrap();
    store
        .sync()
        .expect_refusal("an absent file")
        .says("app.ejson");
    assert_eq!(store.recorded("argv"), "");
}
