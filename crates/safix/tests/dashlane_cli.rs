//! The dashlane target, driven through safix against the stubbed `dcli`.
//!
//! `tests/support/dcli-stub.rs` states how its answers were read out of the
//! Dashlane CLI's source and that nothing was observed against the real tool.
//! Dashlane is read into safix only, so what this suite holds is that safix
//! reads, refuses every mode that would write, and asks `dcli` nothing else.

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

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn map(fixture: &mut Fixture, id: &str, mode: &str, name: &str, title: &str, fields: &Value) {
    fixture.seed_store_mapping(
        "dashlane",
        id,
        mode,
        ("alice", name),
        &json!({ "title": title }),
        fields,
    );
}

fn credentials(fixture: &Fixture, held: &Value) {
    std::fs::create_dir_all(fixture.dashlane_spool()).unwrap();
    std::fs::write(
        fixture.dashlane_spool().join("credentials.json"),
        serde_json::to_string(held).unwrap(),
    )
    .unwrap();
}

/// Every invocation was a read.
fn only_read(fixture: &Fixture) {
    for line in fixture.dashlane_recorded("argv").lines() {
        let verb = line.split_whitespace().next().unwrap_or("");
        assert!(
            ["status", "sync", "password"].contains(&verb),
            "safix ran `dcli {line}`"
        );
    }
    assert!(!fixture.dashlane_recorded("exit").contains("forbidden"));
}

#[test]
fn a_credential_is_pulled_by_its_exact_title_and_a_longer_title_is_not_it() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "dashlane-to-safix",
        "pull-me",
        "grafana",
        &json!({ "username": "alice@example.com" }),
    );
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-before")
        .expect_success("seeding the safix side");
    credentials(
        &fixture,
        &json!([
            { "id": "1", "title": "grafana", "login": "alice@example.com",
              "password": "vault-value\nsecond line", "url": "", "note": "" },
            { "id": "2", "title": "grafana-old", "login": "", "password": "stale",
              "url": "", "note": "" },
        ]),
    );
    let extra = fixture.dashlane_env();
    let extra = borrowed(&extra);
    let run = fixture
        .run_env(&["sync", "dashlane"], None, &extra)
        .expect_success("a pull of one credential");
    run.says("pull  grafana -> alice.pull-me  dashlane-to-safix  pulled");
    run.silent_about("vault-value");
    assert_eq!(
        fixture.value(ALICE_FILE, "pull-me"),
        "vault-value\nsecond line"
    );
    assert!(
        !fixture.dashlane_recorded("argv").contains("vault-value"),
        "a value reached an argument vector"
    );
    only_read(&fixture);

    // The vault's titles are not listed as lingering: there is no folder to
    // scope them to.
    run.silent_about("grafana-old");
}

#[test]
fn two_credentials_with_the_title_are_refused() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "dashlane-to-safix",
        "pull-me",
        "grafana",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-value")
        .expect_success("seeding the safix side");
    credentials(
        &fixture,
        &json!([
            { "id": "1", "title": "grafana", "password": "first" },
            { "id": "2", "title": "grafana", "password": "second" },
        ]),
    );
    let extra = fixture.dashlane_env();
    let extra = borrowed(&extra);
    fixture
        .run_env(&["sync", "dashlane"], None, &extra)
        .expect_refusal("an ambiguous title")
        .says("the vault holds 2 credentials with that title");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-value");
}

#[test]
fn a_signed_out_or_locked_vault_and_a_writing_mode_are_refused_before_any_side_is_read() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "dashlane-to-safix",
        "pull-me",
        "grafana",
        &json!({}),
    );
    credentials(&fixture, &json!([]));

    for (switch, remedy) in [
        ("SAFIX_DCLI_STUB_SIGNED_OUT", "dcli sync"),
        (
            "SAFIX_DCLI_STUB_LOCKED",
            "dcli configure save-master-password true",
        ),
    ] {
        let mut extra = fixture.dashlane_env();
        extra.push((switch.to_owned(), "1".to_owned()));
        let extra = borrowed(&extra);
        let refused = fixture
            .run_graphical_env(&["sync", "dashlane"], &extra)
            .expect_refusal(switch);
        assert_eq!(refused.refusal_code(), "manager_signed_out");
        refused.says(remedy);
    }

    let mut extra = fixture.dashlane_env();
    extra.push(("SAFIX_DCLI_STUB_SYNC_FAILS".to_owned(), "1".to_owned()));
    let extra = borrowed(&extra);
    let refused = fixture
        .run_graphical_env(&["audit", "dashlane"], &extra)
        .expect_refusal("a vault that cannot be pulled");
    assert_eq!(refused.refusal_code(), "manager_refresh_failed");
    assert!(
        !fixture.dashlane_recorded("argv").contains("password"),
        "a credential was read after the session check refused"
    );

    for mode in ["safix-to-dashlane", "two-way", "backup"] {
        let mut fixture = Fixture::new();
        fixture.seed_output("push-me", ALICE_FILE);
        map(&mut fixture, "push", mode, "push-me", "grafana", &json!({}));
        let extra = fixture.dashlane_env();
        let extra = borrowed(&extra);
        let refused = fixture
            .run_graphical_env(&["sync", "dashlane"], &extra)
            .expect_refusal(mode);
        assert_eq!(refused.refusal_code(), "manager_mode_refused");
        assert!(
            fixture.dashlane_recorded("argv").is_empty(),
            "dcli was run for a {mode} mapping"
        );
    }
}

#[test]
fn audit_compares_without_writing_safix() {
    let mut fixture = Fixture::new();
    fixture.seed_output("pull-me", ALICE_FILE);
    map(
        &mut fixture,
        "pull",
        "dashlane-to-safix",
        "pull-me",
        "grafana",
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "pull-me"], "safix-value")
        .expect_success("seeding the safix side");
    credentials(
        &fixture,
        &json!([{ "id": "1", "title": "grafana", "password": "vault-value" }]),
    );
    let extra = fixture.dashlane_env();
    let extra = borrowed(&extra);
    let head = fixture.head();
    fixture
        .run_env(&["audit", "dashlane"], None, &extra)
        .expect_refusal("a diverged mapping")
        .says("diverged");
    assert_eq!(fixture.head(), head, "audit committed");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "safix-value");
    only_read(&fixture);
}
