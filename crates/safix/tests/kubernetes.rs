//! `safix sync kubernetes` and `safix audit kubernetes` against the stand-in
//! `tests/support/kubectl-stub.rs`; `kubernetes_cli.rs` drives the real
//! `kubectl` against an HTTP double of the API server.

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
        "kubernetes",
        "safix-kubectl-stub",
        mode,
        &json!({ "namespace": "app", "secret": "web", "key": "token" }),
    );
    store
        .fixture
        .store_settings_are("kubernetes", json!({ "context": "fixture" }));
    store
}

fn secret(store: &Stubbed, name: &str) -> Value {
    serde_json::from_str(&store.recorded(&format!("app.{name}.json"))).unwrap_or(Value::Null)
}

/// A push creates the Secret, a later one changes its key alone, and the value
/// is in no argument vector.
#[test]
fn a_push_creates_then_changes_one_key() {
    let store = store("safix-to-kubernetes");
    store.safix_holds("first-value");
    store.sync().expect_success("a create").says("updated");
    assert_eq!(
        secret(&store, "web"),
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": { "name": "web", "namespace": "app" },
            "data": { "token": "Zmlyc3QtdmFsdWU=" },
        })
    );
    store
        .sync()
        .expect_success("a second run")
        .says("unchanged");
    assert_eq!(store.recorded("mutations"), "app/web\n");

    let mut theirs = secret(&store, "web");
    theirs["data"]["password"] = json!("a2VwdA==");
    theirs["metadata"]["labels"] = json!({ "owner": "them" });
    store.switch("app.web.json", &theirs.to_string());
    store.safix_holds("second-value");
    store.sync().expect_success("a patch").says("updated");
    theirs["data"]["token"] = json!("c2Vjb25kLXZhbHVl");
    assert_eq!(secret(&store, "web"), theirs);
}

/// A pull takes the bytes the key holds, and a two-way mapping follows the
/// cluster with its record outside the Secret pods read.
#[test]
fn a_two_way_mapping_follows_the_cluster() {
    let store = store("two-way");
    store.safix_holds("agreed");
    store.sync().expect_success("the first run").says("updated");
    assert_eq!(
        secret(&store, "web")["data"].as_object().unwrap().len(),
        1,
        "the record is not a key pods mount"
    );
    let record = secret(&store, "web.safix-sync-state");
    assert!(record["data"]["token"].is_string());
    // The base64 of a salted record's beginning, `safix-sync-v2 `, up to its
    // last whole group.
    let token = record["data"]["token"].as_str().unwrap();
    assert!(token.starts_with("c2FmaXgtc3luYy12"), "{token}");
    let (_, version) = token.split_at("c2FmaXgtc3luYy12".len());
    assert!(version.starts_with("Mi"), "{token}");

    let mut theirs = secret(&store, "web");
    theirs["data"]["token"] = json!("bW92ZWQK");
    store.switch("app.web.json", &theirs.to_string());
    store.sync().expect_success("the second run").says("pulled");
    assert_eq!(store.held(), "moved\n");
}

/// A backup leaves a key that differs, and an audit writes nothing.
#[test]
fn a_backup_never_overwrites() {
    let store = store("backup");
    store.switch(
        "app.web.json",
        r#"{"kind":"Secret","data":{"token":"dGhlaXJz"}}"#,
    );
    store.safix_holds("ours");
    store.audit();
    store.sync();
    assert_eq!(store.recorded("mutations"), "");
}

/// Every state safix cannot use refuses and writes nothing.
#[test]
fn unusable_states_are_refused_without_writing() {
    let mut store = store("safix-to-kubernetes");
    store.safix_holds("ours");
    store.switch("down", "");
    store
        .sync()
        .expect_refusal("no server")
        .says("did not answer")
        .says("--context fixture");
    assert_eq!(
        store.recorded("argv"),
        "--context fixture get --raw=/version\n",
        "a Secret was asked for after the server did not answer"
    );
    std::fs::remove_file(store.spool("down")).unwrap();

    store.switch("unauthorized", "");
    store
        .sync()
        .expect_refusal("no permission")
        .says("could not be read")
        .says("auth can-i");
    std::fs::remove_file(store.spool("unauthorized")).unwrap();

    store.switch(
        "app.web.json",
        r#"{"kind":"Secret","immutable":true,"data":{"token":"b2xk"}}"#,
    );
    store
        .sync()
        .expect_refusal("an immutable Secret")
        .says("immutable");

    store
        .fixture
        .store_settings_are("kubernetes", json!({ "context": "elsewhere" }));
    store
        .sync()
        .expect_refusal("a context that is not there")
        .says("does not exist");
    store
        .fixture
        .store_settings_are("kubernetes", json!({ "context": null }));
    store
        .sync()
        .expect_refusal("no declared context")
        .says("no context is declared");
    assert_eq!(store.recorded("mutations"), "");
}

/// A value the cluster changed on its way in is caught by reading it back.
#[test]
fn a_value_the_cluster_did_not_keep_is_reported() {
    let store = store("safix-to-kubernetes");
    store.safix_holds("whole");
    store.switch("lossy", "");
    store
        .sync()
        .expect_refusal("a lossy write")
        .says("did not give back the value");
}
