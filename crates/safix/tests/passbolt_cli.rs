//! The passbolt target, driven through safix against the stubbed `passbolt`.
//!
//! `tests/support/passbolt-stub.rs` answers what `go-passbolt-cli` 0.5.2
//! answers and records every invocation, and `tests/passbolt_client.rs` drives
//! the client itself. What this suite adds is the claim about safix: that it
//! only ever reads one resource by id, with standard input closed, and what it
//! refuses.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

const RESOURCE: &str = "11111111-1111-4111-8111-111111111111";
const EMPTY: &str = "22222222-2222-4222-8222-222222222222";
const ABSENT: &str = "33333333-3333-4333-8333-333333333333";

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// A passbolt mapping of alice's `name`, holding `safix-before`, from `id`.
fn map(fixture: &mut Fixture, mapping: &str, mode: &str, name: &str, id: &str, fields: &Value) {
    fixture.seed_output(name, ALICE_FILE);
    fixture.seed_store_mapping(
        "passbolt",
        mapping,
        mode,
        ("alice", name),
        &json!({ "id": id }),
        fields,
    );
    fixture
        .run_with(&["set", "alice", name], "safix-before")
        .expect_success("seeding the safix side");
}

#[test]
fn a_resource_is_pulled_by_its_id_and_an_absent_or_empty_one_is_refused() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "held",
        "passbolt-to-safix",
        "pull-me",
        RESOURCE,
        &json!({ "username": "alice", "url": "https://other.example.invalid" }),
    );
    map(
        &mut fixture,
        "empty",
        "passbolt-to-safix",
        "pull-empty",
        EMPTY,
        &json!({}),
    );
    map(
        &mut fixture,
        "gone",
        "passbolt-to-safix",
        "pull-nothing",
        ABSENT,
        &json!({}),
    );
    fixture.manager_holds(
        "passbolt",
        "resources.json",
        &json!({
            RESOURCE: {
                "name": "grafana", "username": "alice", "uri": "https://grafana.example.invalid",
                "password": "VAULT-VALUE\nSECOND-LINE",
            },
            EMPTY: { "name": "empty", "password": "" },
        }),
    );
    let mut extra = fixture.manager_env("passbolt");
    extra.push((
        "SAFIX_PASSBOLT_STUB_FORBIDDEN".to_owned(),
        "VAULT-VALUE,SECOND-LINE,safix-before".to_owned(),
    ));
    let extra = borrowed(&extra);

    let run = fixture
        .run_env(&["sync", "passbolt"], None, &extra)
        .expect_refusal("one resource that is there and two that cannot be pulled");
    run.says(&format!(
        "held  {RESOURCE} -> alice.pull-me  passbolt-to-safix  pulled"
    ));
    run.says(&format!("Passbolt holds no item at '{ABSENT}'"));
    run.says(EMPTY);
    run.silent_about("VAULT-VALUE");
    assert_eq!(
        fixture.value(ALICE_FILE, "pull-me"),
        "VAULT-VALUE\nSECOND-LINE"
    );
    assert_eq!(fixture.value(ALICE_FILE, "pull-empty"), "safix-before");
    assert_eq!(fixture.value(ALICE_FILE, "pull-nothing"), "safix-before");

    // Each resource was read once, the login check included, by id and with
    // nothing on standard input.
    let argv = fixture.manager_recorded("passbolt", "argv");
    let mut read: Vec<&str> = argv.lines().collect();
    read.sort_unstable();
    assert_eq!(
        read,
        [RESOURCE, EMPTY, ABSENT].map(|id| format!("get resource --id {id} --json"))
    );
    assert_eq!(fixture.manager_recorded("passbolt", "stdin"), "0\n0\n0\n");

    // The declared url is not the one the resource holds; safix reports it and
    // writes neither side.
    fixture
        .run_env(&["audit", "passbolt", "held"], None, &extra)
        .expect_refusal("a field that differs")
        .says("url");
}

#[test]
fn a_client_that_cannot_log_in_is_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "held",
        "passbolt-to-safix",
        "pull-me",
        RESOURCE,
        &json!({}),
    );
    for words in [
        "serverAddress is not defined",
        "userPrivateKey is not defined",
        "reading Password: EOF",
        "creating Client: get Private Key: unlock Key: gopenpgp: error in unlocking key",
        "logging in: handling MFA callback: reading TOTP: EOF",
    ] {
        let _ = std::fs::remove_file(fixture.manager_spool("passbolt").join("argv"));
        let mut extra = fixture.manager_env("passbolt");
        extra.push((
            "SAFIX_PASSBOLT_STUB_LOGIN_FAILS".to_owned(),
            words.to_owned(),
        ));
        let refused = fixture
            .run_graphical_env(&["sync", "passbolt"], &borrowed(&extra))
            .expect_refusal(words);
        assert_eq!(
            refused.refusal_code(),
            "manager_signed_out",
            "for '{words}'"
        );
        refused.says("go-passbolt-cli.toml");
        assert_eq!(
            fixture.manager_recorded("passbolt", "argv").lines().count(),
            1
        );
    }

    // A server that did not answer says nothing about the login.
    let mut extra = fixture.manager_env("passbolt");
    extra.push((
        "SAFIX_PASSBOLT_STUB_LOGIN_FAILS".to_owned(),
        "logging in: doing Stage 1 Request: doing Request: request: Post \
         \"http://127.0.0.1:1/auth/login.json\": dial tcp 127.0.0.1:1: connect: connection refused"
            .to_owned(),
    ));
    let run = fixture
        .run_env(&["sync", "passbolt"], None, &borrowed(&extra))
        .expect_refusal("an unreachable server");
    run.says("not judged");
    run.says("connection refused");
    run.silent_about("nobody is signed in");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-before");
}

#[test]
fn every_mode_that_writes_is_refused_before_passbolt_is_run() {
    for mode in ["safix-to-passbolt", "two-way", "backup"] {
        let mut fixture = Fixture::new();
        map(&mut fixture, "push", mode, "push-me", RESOURCE, &json!({}));
        let extra = fixture.manager_env("passbolt");
        let refused = fixture
            .run_graphical_env(&["sync", "passbolt"], &borrowed(&extra))
            .expect_refusal(mode);
        assert_eq!(refused.refusal_code(), "manager_mode_refused");
        assert!(
            fixture.manager_recorded("passbolt", "argv").is_empty(),
            "passbolt was run for a {mode} mapping"
        );
    }
}
