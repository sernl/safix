//! The bws target, driven through safix against the stubbed `bws`.
//!
//! `tests/support/bws-stub.rs` answers what `bws` 2.1.0 printed for the same
//! invocations and records every one. What this suite adds is the claim about
//! safix: that it only ever lists, with what environment, and what it refuses.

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

const PROJECT: &str = "e325ea69-a3ab-4dff-836f-b02e013fe530";
const TOKEN: &str = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.fixture:X8vbvA0bduihIDe/qrzIQQ==";

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// The stub's environment, with the operator's access token.
fn signed_in(fixture: &Fixture) -> Vec<(String, String)> {
    let mut extra = fixture.manager_env("bws");
    extra.push(("BWS_ACCESS_TOKEN".to_owned(), TOKEN.to_owned()));
    extra
}

/// A bws mapping of alice's `name`, holding `safix-before`, from `key`.
fn map(fixture: &mut Fixture, id: &str, mode: &str, name: &str, key: &str, fields: &Value) {
    fixture.seed_output(name, ALICE_FILE);
    fixture.seed_store_mapping(
        "bws",
        id,
        mode,
        ("alice", name),
        &json!({ "project": PROJECT, "key": key }),
        fields,
    );
    fixture
        .run_with(&["set", "alice", name], "safix-before")
        .expect_success("seeding the safix side");
}

#[test]
fn a_secret_is_pulled_by_its_key_and_an_undeclared_one_is_reported() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "bws-to-safix",
        "pull-me",
        "team/DB",
        &json!({ "notes": "from ops" }),
    );
    map(
        &mut fixture,
        "gone",
        "bws-to-safix",
        "pull-nothing",
        "GONE",
        &json!({}),
    );
    fixture.manager_holds(
        "bws",
        "projects.json",
        &json!({ PROJECT: [
            { "key": "team/DB", "value": "VAULT-VALUE\nSECOND-LINE\n", "note": "from ops" },
            { "key": "BY-HAND", "value": "OTHER-VALUE" },
        ] }),
    );
    let mut extra = signed_in(&fixture);
    extra.push((
        "SAFIX_BWS_STUB_FORBIDDEN".to_owned(),
        "VAULT-VALUE,SECOND-LINE,OTHER-VALUE,safix-before".to_owned(),
    ));
    let extra = borrowed(&extra);

    let run = fixture
        .run_env(&["sync", "bws"], None, &extra)
        .expect_refusal("one secret that is there and one that is not");
    run.says(&format!(
        "pull  {PROJECT}/team/DB -> alice.pull-me  bws-to-safix  pulled"
    ));
    run.says(&format!(
        "Bitwarden Secrets Manager holds no item at '{PROJECT}/GONE'"
    ));
    run.says(&format!(
        "{PROJECT}/BY-HAND is in the store and no mapping declares it."
    ));
    run.silent_about("VAULT-VALUE");
    assert!(
        fixture
            .value(ALICE_FILE, "pull-me")
            .starts_with("VAULT-VALUE\nSECOND-LINE")
    );
    assert_eq!(fixture.value(ALICE_FILE, "pull-nothing"), "safix-before");

    // One listing served both mappings, the session check and the report.
    assert_eq!(
        fixture.manager_recorded("bws", "argv"),
        format!("secret list {PROJECT} --output json\n")
    );
    // The value agrees now, the note included.
    fixture
        .run_env(&["audit", "bws", "pull"], None, &extra)
        .expect_success("both sides agree");
}

#[test]
fn a_key_two_secrets_share_is_refused() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "bws-to-safix",
        "pull-me",
        "DB",
        &json!({}),
    );
    fixture.manager_holds(
        "bws",
        "projects.json",
        &json!({ PROJECT: [{ "key": "DB", "value": "first" }, { "key": "DB", "value": "second" }] }),
    );
    let extra = signed_in(&fixture);
    fixture
        .run_env(&["sync", "bws"], None, &borrowed(&extra))
        .expect_refusal("an ambiguous key")
        .says("the project holds 2 secrets with that key");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-before");
}

#[test]
fn a_token_that_is_missing_malformed_or_rejected_is_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "bws-to-safix",
        "pull-me",
        "DB",
        &json!({}),
    );
    fixture.manager_holds("bws", "projects.json", &json!({ PROJECT: [] }));

    for (token, switch, ran) in [
        ("", None, 0),
        ("no-key-in-this", None, 1),
        (TOKEN, Some("SAFIX_BWS_STUB_REJECTED"), 1),
    ] {
        let _ = std::fs::remove_file(fixture.manager_spool("bws").join("argv"));
        let mut extra = fixture.manager_env("bws");
        extra.push(("BWS_ACCESS_TOKEN".to_owned(), token.to_owned()));
        if let Some(switch) = switch {
            extra.push((switch.to_owned(), "1".to_owned()));
        }
        let refused = fixture
            .run_graphical_env(&["sync", "bws"], &borrowed(&extra))
            .expect_refusal("a token bws cannot use");
        assert_eq!(refused.refusal_code(), "manager_signed_out");
        refused.says("export BWS_ACCESS_TOKEN=");
        assert_eq!(
            fixture.manager_recorded("bws", "argv").lines().count(),
            ran,
            "for the token '{token}'"
        );
    }
}

/// A project the token cannot see says nothing about the token, so it is the
/// mapping that could not be judged and not the session that is refused.
#[test]
fn a_project_the_token_cannot_see_is_not_a_signed_out_session() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "bws-to-safix",
        "pull-me",
        "DB",
        &json!({}),
    );
    let extra = signed_in(&fixture);
    let run = fixture
        .run_env(&["sync", "bws"], None, &borrowed(&extra))
        .expect_refusal("a project that answers 404");
    run.says("not judged");
    run.says("[404 Not Found]");
    run.silent_about("nobody is signed in");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-before");
}

#[test]
fn every_mode_that_writes_is_refused_before_bws_is_run() {
    for mode in ["safix-to-bws", "two-way", "backup"] {
        let mut fixture = Fixture::new();
        map(&mut fixture, "push", mode, "push-me", "DB", &json!({}));
        let extra = signed_in(&fixture);
        let refused = fixture
            .run_graphical_env(&["sync", "bws"], &borrowed(&extra))
            .expect_refusal(mode);
        assert_eq!(refused.refusal_code(), "manager_mode_refused");
        assert!(
            fixture.manager_recorded("bws", "argv").is_empty(),
            "bws was run for a {mode} mapping"
        );
    }
}
