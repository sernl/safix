//! `safix sync` and `safix audit` with Doppler, driven against a modelled
//! client and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; the client is
//! `tests/support/doppler-stub.rs`, whose header says where its answers come
//! from. It fails any invocation whose argument vector or environment carries a
//! value it holds or a line of its spool's `forbidden` file, and any verb that
//! could delete, so a run that succeeds here sent no value on the command line
//! and deleted nothing. The service itself is run by no check.
//! `harness::refuse_a_real_secret_server` holds every run to the stub.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::{Value, json};

const NAME: &str = "DB_PASSWORD";
const COMPANION: &str = "DB_PASSWORD_SAFIX_SYNC_STATE";

/// alice's `db-password` mapped to `DB_PASSWORD` with `mode`, her safix value
/// set to `value`, and that value forbidden in any argument vector or
/// environment.
fn declared(mode: &str, value: &str) -> Fixture {
    declared_as(mode, NAME, value)
}

fn declared_as(mode: &str, name: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.store_settings_are(
        "doppler",
        json!({ "project": "backend", "config": "prd", "prefix": "DB_" }),
    );
    fixture.seed_store_mapping(
        "doppler",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "name": name }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    std::fs::create_dir_all(fixture.doppler_spool()).unwrap();
    std::fs::write(fixture.doppler_spool().join("forbidden"), value).unwrap();
    fixture
}

fn run(fixture: &Fixture, verb: &str, switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.doppler_env();
    environment.retain(|(name, _)| !switches.iter().any(|(switch, _)| switch == name));
    environment.extend(
        switches
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(&[verb, "doppler"], "", &borrowed)
}

/// What the store holds, by name, as another writer or a run left it.
fn seed(fixture: &Fixture, held: &Value) {
    std::fs::write(fixture.doppler_spool().join("held.json"), held.to_string()).unwrap();
}

fn holds(fixture: &Fixture, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(fixture.doppler_spool().join("held.json")).ok()?;
    let held: Value = serde_json::from_str(&text).unwrap();
    held[name]["value"].as_str().map(str::to_owned)
}

fn recorded(fixture: &Fixture, name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture.doppler_spool().join(name))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The stub was reached, and nothing was sent to it to store.
fn nothing_was_sent(fixture: &Fixture) {
    let vectors = recorded(fixture, "argv");
    assert!(!vectors.is_empty(), "the client was never run");
    assert!(
        vectors.iter().all(|vector| !vector.contains("secrets set")),
        "{vectors:?}"
    );
}

/// A push creates the secret with exactly the value, several lines, quotes,
/// a reference and a final newline included.
#[test]
fn a_push_creates_the_secret_exactly() {
    let value =
        "-----BEGIN KEY-----\n\n a \"b\" \\ 'c' = # ${OTHER} \u{e9}\u{2028}\n-----END KEY-----\n";
    let fixture = declared("safix-to-doppler", value);
    seed(&fixture, &json!({ "OTHER": { "value": "expanded" } }));

    run(&fixture, "sync", &[]).expect_success("a push into Doppler");

    assert_eq!(holds(&fixture, NAME).as_deref(), Some(value));
    assert_eq!(holds(&fixture, "OTHER").as_deref(), Some("expanded"));
    run(&fixture, "audit", &[]).expect_success("an audit after the push");
    run(&fixture, "sync", &[]).expect_success("a second sync");
    assert_eq!(recorded(&fixture, "writes"), [NAME], "a second sync wrote");
}

/// A pull copies the stored text into safix, a reference unexpanded, and
/// writes nothing to the store.
#[test]
fn a_pull_takes_the_stored_text_and_not_what_a_reference_expands_to() {
    let fixture = declared("doppler-to-safix", "before");
    seed(
        &fixture,
        &json!({ NAME: { "value": "at-${HOST}\n" }, "HOST": { "value": "db.internal" } }),
    );

    run(&fixture, "sync", &[]).expect_success("a pull from Doppler");

    // The harness reads a value back without its final newline; the audit
    // compares both sides exactly.
    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "at-${HOST}");
    run(&fixture, "audit", &[]).expect_success("an audit after the pull");
    nothing_was_sent(&fixture);
}

/// A two-way mapping remembers the agreement in a companion, follows the side
/// that moved, and refuses to choose when both did.
#[test]
fn a_two_way_mapping_follows_the_side_that_moved() {
    let fixture = declared("two-way", "agreed");
    run(&fixture, "sync", &[]).expect_success("the first agreement");
    let memory = holds(&fixture, COMPANION).expect("no companion was written");
    assert!(!memory.contains("agreed"), "the companion holds the value");

    seed(
        &fixture,
        &json!({ NAME: { "value": "theirs" }, COMPANION: { "value": memory } }),
    );
    run(&fixture, "sync", &[]).expect_success("following the store");
    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "theirs");

    let memory = holds(&fixture, COMPANION).unwrap();
    seed(
        &fixture,
        &json!({ NAME: { "value": "their-second" }, COMPANION: { "value": memory } }),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], "our-second")
        .expect_success("a new value in safix");
    run(&fixture, "sync", &[]).expect_refusal("both sides moved");
    assert_eq!(holds(&fixture, NAME).as_deref(), Some("their-second"));
}

/// `backup` fills an empty address and never replaces a value.
#[test]
fn a_backup_never_replaces_a_value() {
    let fixture = declared("backup", "ours");
    seed(&fixture, &json!({ NAME: { "value": "theirs" } }));

    let _ = run(&fixture, "sync", &[]);

    assert_eq!(holds(&fixture, NAME).as_deref(), Some("theirs"));
    nothing_was_sent(&fixture);
}

/// A value another writer sets between this run's read and its write is
/// refused at the second look and kept.
#[test]
fn a_secret_that_moved_after_the_read_is_refused_and_kept() {
    for before in [json!({}), json!({ NAME: { "value": "first" } })] {
        let fixture = declared("safix-to-doppler", "ours");
        seed(&fixture, &before);

        run(
            &fixture,
            "sync",
            &[("SAFIX_DOPPLER_STUB_MOVES", "DB_PASSWORD=theirs")],
        )
        .expect_refusal("a write onto a secret that moved")
        .says("changed after this run read it");

        assert_eq!(holds(&fixture, NAME).as_deref(), Some("theirs"));
        nothing_was_sent(&fixture);
    }
}

/// A store that keeps something other than what was sent is reported, not
/// taken for a success.
#[test]
fn a_write_the_store_changed_is_reported() {
    let fixture = declared("safix-to-doppler", "ends-in-space ");

    run(&fixture, "sync", &[("SAFIX_DOPPLER_STUB_TRIMS", "1")])
        .expect_refusal("a write that did not read back")
        .says("did not return the value that was sent")
        .silent_about("ends-in-space ");
}

/// A client that may only read is refused with its own words and no value.
#[test]
fn a_refused_write_is_reported_without_the_value() {
    let fixture = declared("safix-to-doppler", "unsent-value");

    run(
        &fixture,
        "sync",
        &[("SAFIX_DOPPLER_STUB_REFUSES_WRITES", "1")],
    )
    .expect_refusal("a write the service denied")
    .says("does not have write access")
    .silent_about("unsent-value");

    assert_eq!(holds(&fixture, NAME), None);
}

/// A value the store does not return is refused rather than overwritten.
#[test]
fn a_value_the_store_does_not_return_is_never_written_over() {
    let fixture = declared("safix-to-doppler", "ours");
    seed(
        &fixture,
        &json!({ NAME: { "value": "unreadable", "restricted": true } }),
    );

    run(&fixture, "sync", &[])
        .expect_refusal("a value that cannot be compared")
        .says("visibility is restricted");

    assert_eq!(holds(&fixture, NAME).as_deref(), Some("unreadable"));
    nothing_was_sent(&fixture);
}

/// A name the client would read as two is refused before it is asked about.
#[test]
fn a_name_that_reads_as_two_is_refused() {
    for name in ["DB,PASSWORD", "DB=PASSWORD"] {
        let fixture = declared_as("safix-to-doppler", name, "unsent-value");

        run(&fixture, "sync", &[])
            .expect_refusal("an ambiguous name")
            .says("names 2 secrets");

        nothing_was_sent(&fixture);
        assert!(
            recorded(&fixture, "argv")
                .iter()
                .all(|vector| !vector.contains("secrets get")),
            "the client was asked about it"
        );
    }
}

/// An audit lists what no mapping declares under the prefix, and leaves out
/// the companion and anything outside the prefix.
#[test]
fn an_audit_lists_what_no_mapping_declares() {
    let fixture = declared("safix-to-doppler", "same");
    seed(
        &fixture,
        &json!({
            NAME: { "value": "same" },
            "DB_STRAY": { "value": "stray-value" },
            "ELSEWHERE": { "value": "other-value" },
        }),
    );

    let report = run(&fixture, "audit", &[]).expect_success("an audit");

    report.says("DB_STRAY").silent_about("ELSEWHERE");
    report.silent_about("stray-value");
    nothing_was_sent(&fixture);
}

/// A client without a token is refused before any mapping is read, naming
/// the login.
#[test]
fn a_client_without_a_token_is_refused_naming_the_login() {
    let fixture = declared("safix-to-doppler", "unsent-value");

    run(&fixture, "sync", &[("SAFIX_DOPPLER_STUB_SIGNED_OUT", "1")])
        .expect_refusal("a run without a token")
        .says("doppler login");

    assert_eq!(recorded(&fixture, "argv").len(), 1);
}

/// A token of another project's config of the same name is refused, because
/// the run would read and write there.
#[test]
fn a_token_that_answers_about_another_project_is_refused() {
    let fixture = declared("safix-to-doppler", "unsent-value");

    run(
        &fixture,
        "sync",
        &[("SAFIX_DOPPLER_STUB_ANSWERS_PROJECT", "elsewhere")],
    )
    .expect_refusal("a token of another project")
    .says("answered about another project");

    assert_eq!(recorded(&fixture, "argv").len(), 1);
}

/// What the client's reading of lines would change is refused before anything
/// is sent.
#[test]
fn a_value_the_client_would_change_is_refused_before_it_is_sent() {
    let long = "x".repeat(65_536);
    for (value, held) in [
        ("line\r\nnext", "a carriage return at the end of a line"),
        (long.as_str(), "a line longer than 65535 bytes"),
    ] {
        let fixture = declared("safix-to-doppler", value);

        run(&fixture, "sync", &[])
            .expect_refusal("a value the client would change")
            .says(held);

        nothing_was_sent(&fixture);
    }
}
