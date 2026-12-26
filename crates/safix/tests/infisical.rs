//! `safix sync` and `safix audit` with Infisical, driven against a modelled
//! client and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; the client is
//! `tests/support/infisical-stub.rs`, whose header says where its answers come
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
        "infisical",
        json!({
            "address": "https://infisical.example.com",
            "project": "p-1",
            "environment": "prod",
            "path": "/backend",
            "prefix": "DB_",
        }),
    );
    fixture.seed_store_mapping(
        "infisical",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "name": name }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    std::fs::create_dir_all(fixture.infisical_spool()).unwrap();
    std::fs::write(fixture.infisical_spool().join("forbidden"), value).unwrap();
    fixture
}

fn run(fixture: &Fixture, verb: &str, switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.infisical_env();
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
    fixture.run_sync(&[verb, "infisical"], "", &borrowed)
}

/// What the store holds, by name, as another writer or a run left it.
fn seed(fixture: &Fixture, held: &Value) {
    std::fs::write(
        fixture.infisical_spool().join("held.json"),
        held.to_string(),
    )
    .unwrap();
}

fn holds(fixture: &Fixture, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(fixture.infisical_spool().join("held.json")).ok()?;
    let held: Value = serde_json::from_str(&text).unwrap();
    held[name]["value"].as_str().map(str::to_owned)
}

fn recorded(fixture: &Fixture, name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture.infisical_spool().join(name))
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
    let fixture = declared("safix-to-infisical", value);
    seed(&fixture, &json!({ "OTHER": { "value": "expanded" } }));

    run(&fixture, "sync", &[]).expect_success("a push into Infisical");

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
    let fixture = declared("infisical-to-safix", "before");
    seed(
        &fixture,
        &json!({ NAME: { "value": "at-${HOST}\n" }, "HOST": { "value": "db.internal" } }),
    );

    run(&fixture, "sync", &[]).expect_success("a pull from Infisical");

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
        let fixture = declared("safix-to-infisical", "ours");
        seed(&fixture, &before);

        run(
            &fixture,
            "sync",
            &[("SAFIX_INFISICAL_STUB_MOVES", "DB_PASSWORD=theirs")],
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
    let fixture = declared("safix-to-infisical", "lower-case");

    run(
        &fixture,
        "sync",
        &[("SAFIX_INFISICAL_STUB_UPPERCASES", "1")],
    )
    .expect_refusal("a write that did not read back")
    .says("did not return the value that was sent")
    .silent_about("lower-case");
}

/// A client that may only read is refused with its own words and no value.
#[test]
fn a_refused_write_is_reported_without_the_value() {
    let fixture = declared("safix-to-infisical", "unsent-value");

    run(
        &fixture,
        "sync",
        &[("SAFIX_INFISICAL_STUB_REFUSES_WRITES", "1")],
    )
    .expect_refusal("a write the service denied")
    .says("not allowed to create on secrets")
    .silent_about("unsent-value");

    assert_eq!(holds(&fixture, NAME), None);
}

/// A value the store does not return is refused rather than overwritten.
#[test]
fn a_value_the_store_does_not_return_is_never_written_over() {
    let fixture = declared("safix-to-infisical", "ours");
    seed(
        &fixture,
        &json!({ NAME: { "value": "unreadable", "hidden": true } }),
    );

    run(&fixture, "sync", &[])
        .expect_refusal("a value that cannot be compared")
        .says("may not read its value");

    assert_eq!(holds(&fixture, NAME).as_deref(), Some("unreadable"));
    nothing_was_sent(&fixture);
}

/// A name the client would read as two is refused before it is asked about.
#[test]
fn a_name_that_reads_as_two_is_refused() {
    for name in ["DB,PASSWORD", "DB=PASSWORD"] {
        let fixture = declared_as("safix-to-infisical", name, "unsent-value");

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
    let fixture = declared("safix-to-infisical", "same");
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

/// Without a token the client would start a login of its own, so it is not
/// run at all.
#[test]
fn a_run_without_a_token_never_starts_the_client() {
    let fixture = declared("safix-to-infisical", "unsent-value");

    run(&fixture, "sync", &[("INFISICAL_TOKEN", "")])
        .expect_refusal("a run without a token")
        .says("infisical login --method=universal-auth");

    assert_eq!(recorded(&fixture, "argv"), [""; 0]);
}

/// A service token reads its own project whatever is declared.
#[test]
fn a_service_token_is_refused_before_the_client_is_run() {
    let fixture = declared("safix-to-infisical", "unsent-value");

    run(&fixture, "sync", &[("INFISICAL_TOKEN", "st.fixture.a.b")])
        .expect_refusal("a service token")
        .says("machine identity")
        .silent_about("st.fixture");

    assert_eq!(recorded(&fixture, "argv"), [""; 0]);
}

/// A token the instance refuses, missing or expired, is refused before any
/// mapping is read.
#[test]
fn a_token_the_instance_refuses_is_signed_out() {
    for message in [
        "Token missing",
        "Your token has expired. Please re-authenticate.",
    ] {
        let fixture = declared("safix-to-infisical", "unsent-value");

        run(
            &fixture,
            "sync",
            &[("SAFIX_INFISICAL_STUB_REFUSES_TOKEN", message)],
        )
        .expect_refusal("a refused token")
        .says("infisical login --method=universal-auth");

        assert_eq!(recorded(&fixture, "argv").len(), 1);
    }
}

/// A personal override is one person's, and never what a mapping compares.
#[test]
fn a_personal_override_is_not_read_as_the_secret() {
    let fixture = declared("infisical-to-safix", "before");
    seed(
        &fixture,
        &json!({ NAME: { "value": "shared-value", "personal": "mine-alone" } }),
    );

    run(&fixture, "sync", &[]).expect_success("a pull beside an override");

    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "shared-value");
}

/// What the server would trim is refused before anything is sent.
#[test]
fn a_value_the_server_would_trim_is_refused_before_it_is_sent() {
    for value in [" leading", "trailing ", "two-newlines\n\n"] {
        let fixture = declared("safix-to-infisical", value);

        run(&fixture, "sync", &[])
            .expect_refusal("a value the server would trim")
            .says("leading or trailing white space");

        nothing_was_sent(&fixture);
    }
}

/// The link that names standard input was in the run's staging directory, and is
/// gone after a write the store took and after one it refused. A signal during
/// the write is `abort_residue.rs`'s.
#[test]
fn a_push_leaves_no_link_behind() {
    let fixture = declared("safix-to-infisical", "ours");

    run(
        &fixture,
        "sync",
        &[("SAFIX_INFISICAL_STUB_REFUSES_WRITES", "1")],
    )
    .expect_refusal("a write the store refuses");
    assert_eq!(fixture.staging_roots(), [] as [std::path::PathBuf; 0]);

    run(&fixture, "sync", &[]).expect_success("a push");
    assert_eq!(holds(&fixture, NAME).as_deref(), Some("ours"));
    assert_eq!(fixture.staging_roots(), [] as [std::path::PathBuf; 0]);
    let staged = fixture.staging_dir().to_string_lossy().into_owned();
    let writes: Vec<String> = recorded(&fixture, "argv")
        .into_iter()
        .filter(|vector| vector.contains("secrets set"))
        .collect();
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert!(
        writes
            .iter()
            .all(|vector| vector.contains(&format!("--file {staged}/"))),
        "{writes:?}"
    );
}
