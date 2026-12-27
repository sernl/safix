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
            "metadata": { "name": "web", "namespace": "app", "resourceVersion": "1" },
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
    theirs["metadata"]["resourceVersion"] = json!("2");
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

/// Another writer's change to the Secret after this run read it is refused by
/// the server and stays, whichever key it was, and a second run settles it.
#[test]
fn a_secret_changed_after_the_read_is_not_overwritten() {
    for theirs in [
        json!({ "token": "dGhlaXJz" }),
        json!({ "token": "b2xk", "other": "dGhlaXJz" }),
    ] {
        let store = store("safix-to-kubernetes");
        store.safix_holds("ours");
        store.switch(
            "app.web.json",
            r#"{"kind":"Secret","data":{"token":"b2xk"}}"#,
        );
        let changed = json!({
            "kind": "Secret", "metadata": { "resourceVersion": "2" }, "data": theirs,
        });
        store.switch("meanwhile", &format!("web\n{changed}"));

        store
            .sync()
            .expect_refusal("a change made on top of an older Secret")
            .says("another writer changed the Secret")
            .says("safix sync kubernetes")
            .silent_about("ours");
        assert_eq!(secret(&store, "web"), changed);
        assert_eq!(store.recorded("mutations"), "");

        store.sync().expect_success("a second run").says("updated");
        let mut settled = theirs.clone();
        settled["token"] = json!("b3Vycw==");
        assert_eq!(secret(&store, "web")["data"], settled);
    }
}

/// A Secret another writer creates after this run found none is not replaced,
/// and one removed after this run read it is not made again.
#[test]
fn a_secret_that_came_or_went_after_the_read_is_left_as_it_is() {
    let store = store("safix-to-kubernetes");
    store.safix_holds("ours");
    store.switch(
        "meanwhile",
        "web\n{\"kind\":\"Secret\",\"data\":{\"token\":\"dGhlaXJz\"}}",
    );
    store
        .sync()
        .expect_refusal("a create of a Secret that is there by now")
        .says("another writer has created it since");
    assert_eq!(secret(&store, "web")["data"]["token"], json!("dGhlaXJz"));

    store.switch("meanwhile", "web\n");
    store
        .sync()
        .expect_refusal("a change to a Secret that is gone")
        .says("was removed after this run read it");
    assert_eq!(secret(&store, "web"), Value::Null);
    assert_eq!(store.recorded("mutations"), "");
}

/// Two mappings onto one Secret both land, each on the version the other left.
/// Where another writer changed the second key between the two writes, that key
/// is not taken for the one this run compared.
#[test]
fn a_second_key_is_held_to_what_this_run_compared() {
    let mut store = store("safix-to-kubernetes");
    store.fixture.seed_output("second", harness::ALICE_FILE);
    store.fixture.seed_store_mapping(
        "kubernetes",
        "zweite",
        "safix-to-kubernetes",
        ("alice", "second"),
        &json!({ "namespace": "app", "secret": "web", "key": "second" }),
        &json!({}),
    );
    store
        .fixture
        .store_settings_are("kubernetes", json!({ "context": "fixture" }));
    store
        .fixture
        .run_with(&["set", "alice", "second"], "value-two")
        .expect_success("seeding the second entry");
    store.safix_holds("value-one");
    store.sync().expect_success("two creates").says("2 updated");
    assert_eq!(
        secret(&store, "web")["data"],
        json!({ "token": "dmFsdWUtb25l", "second": "dmFsdWUtdHdv" })
    );

    store
        .fixture
        .run_with(&["set", "alice", "second"], "value-drei")
        .expect_success("changing the second entry");
    store.safix_holds("value-eins");
    store.switch("after-write", "web\n{\"second\":\"dGhlaXJz\"}");
    store
        .sync()
        .expect_refusal("a second key changed between the two writes")
        .says("1 updated")
        .says("the key changed after this run read it");
    assert_eq!(
        secret(&store, "web")["data"],
        json!({ "token": "dmFsdWUtZWlucw==", "second": "dGhlaXJz" })
    );
}

/// A Secret without a version to hold a change to is not changed.
#[test]
fn a_secret_without_a_version_is_not_changed() {
    let store = store("safix-to-kubernetes");
    store.safix_holds("ours");
    store.switch(
        "app.web.json",
        r#"{"kind":"Secret","data":{"token":"b2xk"}}"#,
    );
    store.switch("unversioned", "");
    store
        .sync()
        .expect_refusal("a Secret without a resourceVersion")
        .says("without a resourceVersion");
    assert_eq!(store.recorded("mutations"), "");
}
