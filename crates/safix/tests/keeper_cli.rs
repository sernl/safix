//! The keeper target, driven through safix against the stubbed `keeper`.
//!
//! `tests/support/keeper-stub.rs` answers what Keeper Commander 18.2.1's source
//! says and records every invocation. What this suite adds is the claim about
//! safix: that it only ever gets one record by UID, from `/` and with standard
//! input closed, and what it refuses.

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

/// A UID beginning with a dash, which only `--` keeps from being an option.
const RECORD: &str = "-AAAAAAAAAAAAAAAAAAAAA";
const OTHER: &str = "BBBBBBBBBBBBBBBBBBBBBB";
const ABSENT: &str = "CCCCCCCCCCCCCCCCCCCCCC";

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// A keeper mapping of alice's `name`, holding `safix-before`, from `uid`.
fn map(fixture: &mut Fixture, id: &str, mode: &str, name: &str, uid: &str, fields: &Value) {
    fixture.seed_output(name, ALICE_FILE);
    fixture.seed_store_mapping(
        "keeper",
        id,
        mode,
        ("alice", name),
        &json!({ "uid": uid }),
        fields,
    );
    fixture
        .run_with(&["set", "alice", name], "safix-before")
        .expect_success("seeding the safix side");
}

#[test]
fn a_record_is_pulled_by_its_uid_from_outside_the_repository() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "held",
        "keeper-to-safix",
        "pull-me",
        RECORD,
        &json!({ "username": "alice" }),
    );
    map(
        &mut fixture,
        "gone",
        "keeper-to-safix",
        "pull-nothing",
        ABSENT,
        &json!({}),
    );
    fixture.manager_holds(
        "keeper",
        "records.json",
        &json!({ RECORD: {
            "title": "grafana", "login": "alice", "password": "VAULT-VALUE\nSECOND-LINE",
        } }),
    );
    let mut extra = fixture.manager_env("keeper");
    extra.push((
        "SAFIX_KEEPER_STUB_FORBIDDEN".to_owned(),
        "VAULT-VALUE,SECOND-LINE,safix-before".to_owned(),
    ));
    let extra = borrowed(&extra);

    let run = fixture
        .run_env(&["sync", "keeper"], None, &extra)
        .expect_refusal("one record that is there and one that is not");
    run.says(&format!(
        "held  {RECORD} -> alice.pull-me  keeper-to-safix  pulled"
    ));
    run.says(&format!("Keeper holds no item at '{ABSENT}'"));
    run.silent_about("VAULT-VALUE");
    assert_eq!(
        fixture.value(ALICE_FILE, "pull-me"),
        "VAULT-VALUE\nSECOND-LINE"
    );
    assert_eq!(fixture.value(ALICE_FILE, "pull-nothing"), "safix-before");

    // Each record was read once, the login check included.
    assert_eq!(
        fixture.manager_recorded("keeper", "argv").lines().count(),
        2
    );
    assert_eq!(fixture.manager_recorded("keeper", "stdin"), "0\n0\n");
    assert!(
        !fixture
            .manager_recorded("keeper", "exit")
            .contains("in-a-directory")
    );
    fixture
        .run_env(&["audit", "keeper", "held"], None, &extra)
        .expect_success("the value and the username agree");
}

/// Commander falls back to matching a UID it does not know against titles, so
/// what it prints can be another record, or several.
#[test]
fn an_object_that_is_not_the_named_record_is_refused() {
    for (others, says) in [
        (
            json!({ OTHER: { "title": format!("about {ABSENT}"), "password": "not-this-one" } }),
            "is not a record with that UID",
        ),
        (
            json!({
                OTHER: { "title": format!("about {ABSENT}"), "password": "not-this-one" },
                RECORD: { "title": format!("again {ABSENT}"), "password": "nor-this-one" },
            }),
            "keeper found several objects by that name",
        ),
    ] {
        let mut fixture = Fixture::new();
        map(
            &mut fixture,
            "pull",
            "keeper-to-safix",
            "pull-me",
            ABSENT,
            &json!({}),
        );
        fixture.manager_holds("keeper", "records.json", &others);
        let extra = fixture.manager_env("keeper");
        fixture
            .run_env(&["sync", "keeper"], None, &borrowed(&extra))
            .expect_refusal("an object that is not the record")
            .says(says);
        assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-before");
    }
}

#[test]
fn a_masked_password_is_refused_rather_than_pulled() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "keeper-to-safix",
        "pull-me",
        RECORD,
        &json!({}),
    );
    fixture.manager_holds(
        "keeper",
        "records.json",
        &json!({ RECORD: { "title": "grafana", "password": "******" } }),
    );
    let extra = fixture.manager_env("keeper");
    let run = fixture
        .run_env(&["sync", "keeper"], None, &borrowed(&extra))
        .expect_refusal("a password this account may not view");
    run.says("does not let this account view it");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-before");
}

/// The second of these exits zero having printed nothing.
#[test]
fn a_login_that_would_have_to_ask_is_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    map(
        &mut fixture,
        "pull",
        "keeper-to-safix",
        "pull-me",
        RECORD,
        &json!({}),
    );
    for switch in [
        "SAFIX_KEEPER_STUB_NO_ACCOUNT",
        "SAFIX_KEEPER_STUB_LOGIN_EXPIRED",
    ] {
        let _ = std::fs::remove_file(fixture.manager_spool("keeper").join("argv"));
        let mut extra = fixture.manager_env("keeper");
        extra.push((switch.to_owned(), "1".to_owned()));
        let refused = fixture
            .run_graphical_env(&["sync", "keeper"], &borrowed(&extra))
            .expect_refusal(switch);
        assert_eq!(refused.refusal_code(), "manager_signed_out", "for {switch}");
        refused.says("this-device persistent-login on");
        assert_eq!(
            fixture.manager_recorded("keeper", "argv").lines().count(),
            1
        );
    }
}

#[test]
fn every_mode_that_writes_is_refused_before_keeper_is_run() {
    for mode in ["safix-to-keeper", "two-way", "backup"] {
        let mut fixture = Fixture::new();
        map(&mut fixture, "push", mode, "push-me", RECORD, &json!({}));
        let extra = fixture.manager_env("keeper");
        let refused = fixture
            .run_graphical_env(&["sync", "keeper"], &borrowed(&extra))
            .expect_refusal(mode);
        assert_eq!(refused.refusal_code(), "manager_mode_refused");
        assert!(
            fixture.manager_recorded("keeper", "argv").is_empty(),
            "keeper was run for a {mode} mapping"
        );
    }
}
