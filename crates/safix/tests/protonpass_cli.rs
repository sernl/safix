//! The protonpass target, driven through safix against the stubbed `pass-cli`.
//!
//! `tests/support/protonpass-stub.rs` states how its answers were established
//! and what was not observed. It records every argument vector, environment and
//! standard input, refuses when a fixture value appears outside standard input,
//! and refuses every verb that changes an existing item or deletes one.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

const VAULT: &str = "Infrastructure";

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn map(fixture: &mut Fixture, id: &str, mode: &str, name: &str, title: &str, fields: &Value) {
    fixture.seed_store_mapping(
        "protonpass",
        id,
        mode,
        ("alice", name),
        &json!({ "vault": VAULT, "title": title }),
        fields,
    );
}

fn item(id: &str, title: &str, password: &str) -> Value {
    json!({
        "id": id, "title": title, "username": "", "password": password,
        "urls": [], "state": "active",
    })
}

/// The one active item the stub holds under a title.
fn held(fixture: &Fixture, title: &str) -> Option<Value> {
    fixture.protonpass_vaults()[VAULT]
        .as_array()?
        .iter()
        .find(|item| item["title"] == json!(title))
        .cloned()
}

/// No invocation the stub refused as one safix must never make.
fn nothing_changed_or_deleted(fixture: &Fixture) {
    let exits = fixture.protonpass_recorded("exit");
    assert!(
        !exits.lines().any(|line| line.starts_with("forbidden-")),
        "safix ran a command that changes, deletes or signs in:\n{exits}"
    );
}

#[test]
fn the_one_way_modes_create_and_pull_and_never_change_an_existing_item() {
    let mut fixture = Fixture::new();
    for name in ["push-me", "pull-me", "back-me-up", "differs"] {
        fixture.seed_output(name, ALICE_FILE);
    }
    map(
        &mut fixture,
        "push",
        "safix-to-protonpass",
        "push-me",
        "pushed",
        &json!({ "username": "alice@example.com", "url": "https://grafana.example.invalid" }),
    );
    map(
        &mut fixture,
        "pull",
        "protonpass-to-safix",
        "pull-me",
        "pulled",
        &json!({}),
    );
    map(
        &mut fixture,
        "copy",
        "backup",
        "back-me-up",
        "copied",
        &json!({}),
    );
    map(
        &mut fixture,
        "over",
        "safix-to-protonpass",
        "differs",
        "existing",
        &json!({}),
    );
    for name in ["push-me", "back-me-up", "differs"] {
        fixture
            .run_with(&["set", "alice", name], &format!("safix-{name}"))
            .expect_success("seeding the safix side");
    }
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-before-the-pull")
        .expect_success("seeding the entry a pull overwrites");
    fixture.protonpass_holds(&json!({
        "Infrastructure": [item("p1", "pulled", "vault-pulled"), item("p2", "existing", "vault-keeps-this")],
    }));
    let extra = fixture.protonpass_env();
    let extra = borrowed(&extra);

    let run = fixture
        .run_env(&["sync", "protonpass"], None, &extra)
        .expect_refusal("a push over an existing item that differs");
    run.says("push  alice.push-me -> Infrastructure/pushed  safix-to-protonpass  updated");
    run.says("pull  Infrastructure/pulled -> alice.pull-me  protonpass-to-safix  pulled");
    run.says("copy  alice.back-me-up -> Infrastructure/copied  backup  updated");
    run.says("safix did not write 'Infrastructure/existing' in Proton Pass");

    let pushed = held(&fixture, "pushed").unwrap();
    assert_eq!(pushed["password"], json!("safix-push-me"));
    assert_eq!(pushed["username"], json!("alice@example.com"));
    assert_eq!(pushed["urls"], json!(["https://grafana.example.invalid"]));
    assert_eq!(
        held(&fixture, "copied").unwrap()["password"],
        json!("safix-back-me-up")
    );
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "vault-pulled");
    assert_eq!(
        held(&fixture, "existing").unwrap()["password"],
        json!("vault-keeps-this"),
        "an existing item was changed"
    );
    let mutations = fixture.protonpass_recorded("mutations");
    assert_eq!(
        mutations.lines().collect::<Vec<_>>(),
        [
            "create Infrastructure/pushed",
            "create Infrastructure/copied"
        ]
    );
    nothing_changed_or_deleted(&fixture);
}

#[test]
fn no_value_and_no_field_ever_travels_an_argument_vector_or_the_environment() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    fixture.seed_output("login", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-protonpass",
        "push-me",
        "pushed",
        &json!({ "username": { "entry": "login" }, "url": "https://SAFIX-URL.invalid" }),
    );
    fixture
        .run_with(&["set", "alice", "login"], "SOURCED-USERNAME")
        .expect_success("seeding the entry a field is sourced from");
    fixture
        .run_with(&["set", "alice", "push-me"], "SECRET-VALUE\nSECOND-LINE")
        .expect_success("seeding a multi-line safix side");
    fixture.protonpass_holds(&json!({ "Infrastructure": [] }));
    let carried = [
        "SECRET-VALUE",
        "SECOND-LINE",
        "SOURCED-USERNAME",
        "SAFIX-URL",
    ];
    let mut extra = fixture.protonpass_env();
    extra.push((
        "SAFIX_PROTON_PASS_STUB_FORBIDDEN".to_owned(),
        carried.join(","),
    ));
    let extra = borrowed(&extra);
    fixture
        .run_env(&["sync", "protonpass"], None, &extra)
        .expect_success("a push declaring a sourced field");

    let exits = fixture.protonpass_recorded("exit");
    assert!(
        !exits.contains("value-in-"),
        "a value left standard input:\n{exits}"
    );
    assert_eq!(
        held(&fixture, "pushed").unwrap()["password"],
        json!("SECRET-VALUE\nSECOND-LINE")
    );
    assert_eq!(
        held(&fixture, "pushed").unwrap()["username"],
        json!("SOURCED-USERNAME")
    );
}

#[test]
fn a_title_held_by_several_active_items_is_refused() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "protonpass-to-safix",
        "pull-me",
        "grafana",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-value")
        .expect_success("seeding the safix side");
    fixture.protonpass_holds(&json!({
        "Infrastructure": [item("g1", "grafana", "first"), item("g2", "grafana", "second")],
    }));
    let extra = fixture.protonpass_env();
    let extra = borrowed(&extra);
    fixture
        .run_env(&["sync", "protonpass"], None, &extra)
        .expect_refusal("an ambiguous title")
        .says("the vault holds 2 active items with that title");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-value");
    assert!(
        !fixture.protonpass_recorded("argv").contains("item view"),
        "an ambiguous item was read"
    );
}

#[test]
fn a_signed_out_client_and_a_two_way_mapping_are_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-protonpass",
        "push-me",
        "pushed",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");
    fixture.protonpass_holds(&json!({ "Infrastructure": [] }));

    let mut extra = fixture.protonpass_env();
    extra.push((
        "SAFIX_PROTON_PASS_STUB_SIGNED_OUT".to_owned(),
        "1".to_owned(),
    ));
    let signed_out = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["sync", "protonpass"], &signed_out)
        .expect_refusal("no session");
    assert_eq!(refused.refusal_code(), "manager_signed_out");
    refused.says("pass-cli login");
    assert_eq!(fixture.protonpass_recorded("argv").lines().count(), 1);

    // A two-way mapping reaching the runtime, which evaluation refuses first.
    let mut fixture = Fixture::new();
    fixture.seed_output("both-ways", ALICE_FILE);
    map(
        &mut fixture,
        "both",
        "two-way",
        "both-ways",
        "both",
        &json!({}),
    );
    let extra = fixture.protonpass_env();
    let extra = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["sync", "protonpass"], &extra)
        .expect_refusal("a two-way mapping");
    assert_eq!(refused.refusal_code(), "manager_mode_refused");
    assert!(
        fixture.protonpass_recorded("argv").is_empty(),
        "pass-cli was run for a mapping the store cannot carry"
    );
}

#[test]
fn audit_compares_without_writing_and_reports_what_no_mapping_declares() {
    let mut fixture = Fixture::new();
    fixture.seed_output("push-me", ALICE_FILE);
    map(
        &mut fixture,
        "push",
        "safix-to-protonpass",
        "push-me",
        "pushed",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");
    fixture.protonpass_holds(&json!({
        "Infrastructure": [item("a1", "pushed", "vault-value"), item("a2", "by-hand", "a person's own")],
    }));
    let extra = fixture.protonpass_env();
    let extra = borrowed(&extra);
    let run = fixture
        .run_env(&["audit", "protonpass"], None, &extra)
        .expect_refusal("a diverged mapping");
    run.says("diverged");
    run.says("Infrastructure/by-hand is in the store and no mapping declares it.");
    run.silent_about("vault-value");
    assert_eq!(fixture.protonpass_recorded("mutations"), "");
    nothing_changed_or_deleted(&fixture);
}
