//! `safix sync` and `safix audit` with Scaleway Secret Manager, driven against a modelled
//! Scaleway CLI and the real everything else.
//!
//! sops, age and git are real here as everywhere in this suite; the CLI is
//! `tests/support/scw-stub.rs`, whose header cites the source it was written
//! from. It fails any invocation whose argument vector or environment carries a
//! value it holds or a line of its spool's `forbidden` file, any value passed
//! other than on standard input, and any operation that could delete, so a run
//! that succeeds here sent no value on the command line and deleted nothing.
//! The service itself is run by no check.
//!
//! `harness::refuse_a_real_secret_server` holds every run to the stub.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::json;

const TARGET: &str = "scaleway-secret-manager";
const TOOL: &str = "SCW";
const PUSH: &str = "safix-to-scaleway-secret-manager";
const NAME: &str = "/app/db";

/// alice's `db-password` mapped to [`NAME`] with `mode`, and her safix value
/// set to `value`.
fn declared(mode: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.store_settings_are(TARGET, json!({ "project": "p1", "region": "fr-par" }));
    fixture.seed_store_mapping(
        TARGET,
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "name": "db", "path": "/app" }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    std::fs::create_dir_all(fixture.cloud_spool(TOOL)).unwrap();
    std::fs::write(fixture.cloud_spool(TOOL).join("forbidden"), value).unwrap();
    fixture
}

fn run(fixture: &Fixture, verb: &str, switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.cloud_env(TOOL);
    environment.extend(
        switches
            .iter()
            .map(|(name, value)| (format!("SAFIX_{TOOL}_STUB_{name}"), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(&[verb, TARGET], "", &borrowed)
}

fn sync(fixture: &Fixture, switches: &[(&str, &str)]) -> Run {
    run(fixture, "sync", switches)
}

fn holds(fixture: &Fixture) -> Vec<String> {
    fixture.cloud_holds(TOOL, NAME).unwrap_or_default()
}

/// The invocations that begin with `operation`.
fn ran(fixture: &Fixture, operation: &str) -> Vec<String> {
    fixture
        .cloud_recorded(TOOL, "argv")
        .into_iter()
        .filter(|vector| vector.starts_with(operation))
        .collect()
}

fn nothing_was_written(fixture: &Fixture) {
    assert!(
        !fixture.cloud_recorded(TOOL, "argv").is_empty(),
        "the CLI was never run, so this asserts nothing"
    );
    assert_eq!(fixture.cloud_recorded(TOOL, "writes"), [] as [String; 0]);
    for operation in ["secret secret create", "secret version create"] {
        assert_eq!(ran(fixture, operation), [] as [String; 0]);
    }
}

/// A push creates the secret from standard input, byte for byte.
#[test]
fn a_push_creates_the_secret_from_standard_input() {
    let value = "@>>>???\r\nl\u{ed}ne two\n";
    let fixture = declared(PUSH, value);

    sync(&fixture, &[]).expect_success("a push");

    assert_eq!(holds(&fixture), [value]);
    assert_eq!(
        ran(&fixture, "secret secret create"),
        [
            "secret secret create project-id=p1 name=db path=/app type=opaque region=fr-par --output=json"
        ]
    );
    let versions = ran(&fixture, "secret version create");
    assert_eq!(versions.len(), 1);
    assert!(versions[0].ends_with(" data=@/dev/stdin region=fr-par --output=json"));
}

/// A change adds a version on top of the one this run read and keeps the old
/// one.
#[test]
fn a_change_adds_a_version_and_keeps_the_old_one() {
    let fixture = declared(PUSH, "second-value");
    fixture.cloud_seed(TOOL, NAME, &["first-value"]);

    sync(&fixture, &[]).expect_success("a change");

    assert_eq!(holds(&fixture), ["first-value", "second-value"]);
    assert_eq!(ran(&fixture, "secret version create").len(), 1);

    sync(&fixture, &[]).expect_success("a run with nothing to do");
    assert_eq!(holds(&fixture), ["first-value", "second-value"]);
}

/// A secret that gained a version after this run read it is refused at the
/// recheck, and nothing is written.
#[test]
fn a_secret_changed_after_the_read_is_refused_at_the_recheck() {
    let fixture = declared(PUSH, "ours-value");
    fixture.cloud_seed(TOOL, NAME, &["theirs-value"]);

    sync(&fixture, &[("MOVES", NAME)])
        .expect_refusal("a write onto a secret that moved")
        .says("changed after this run read it");

    assert_eq!(holds(&fixture), ["theirs-value", "moved-by-another"]);
    nothing_was_written(&fixture);
}

/// A pull copies the store's value into safix and writes nothing to the store.
#[test]
fn a_pull_writes_the_stores_value_into_safix() {
    let fixture = declared("scaleway-secret-manager-to-safix", "safix-before");
    fixture.cloud_seed(TOOL, NAME, &["superseded-value", "from-the-store"]);

    sync(&fixture, &[]).expect_success("a pull");

    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "from-the-store");
    nothing_was_written(&fixture);
}

/// A pull from a name that holds nothing is refused and leaves safix's value.
#[test]
fn a_pull_from_nothing_is_refused() {
    let fixture = declared("scaleway-secret-manager-to-safix", "safix-before");

    sync(&fixture, &[])
        .expect_refusal("a pull from an absent secret")
        .says("holds no secret at");

    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "safix-before");
}

/// A backup never overwrites a secret holding a different value.
#[test]
fn a_backup_never_overwrites_a_differing_secret() {
    let fixture = declared("backup", "safix-copy");
    fixture.cloud_seed(TOOL, NAME, &["the-stores-own"]);

    sync(&fixture, &[]).expect_refusal("a backup meeting a differing secret");

    assert_eq!(holds(&fixture), ["the-stores-own"]);
    nothing_was_written(&fixture);
}

/// A client with no credentials is refused before any mapping is read, naming
/// the login the operator runs.
#[test]
fn a_signed_out_client_is_refused_naming_the_login() {
    let fixture = declared(PUSH, "unsent-value");

    sync(&fixture, &[("SIGNED_OUT", "1")])
        .expect_refusal("a run without credentials")
        .says("not authenticated")
        .says("scw login");

    let vectors = fixture.cloud_recorded(TOOL, "argv");
    assert_eq!(vectors.len(), 1, "a mapping was read: {vectors:?}");
    assert!(vectors[0].starts_with("secret secret list"));
}

/// An answer about another secret than the one asked is refused, and neither
/// secret is written.
#[test]
fn an_answer_about_another_secret_is_refused() {
    let fixture = declared(PUSH, "unsent-value");
    fixture.cloud_seed(TOOL, NAME, &["ours-before"]);
    fixture.cloud_seed(TOOL, "/app/other", &["someone-elses"]);

    sync(&fixture, &[("ANSWERS_AS", "/app/db=/app/other")])
        .expect_refusal("a name another secret answers to")
        .says("names 2 secrets")
        .silent_about("someone-elses");

    nothing_was_written(&fixture);
}

/// A version that does not read back as the value that was sent fails the run,
/// saying so, and the superseded version is kept.
#[test]
fn a_write_that_reads_back_differently_is_reported() {
    let fixture = declared(PUSH, "sent-value");
    fixture.cloud_seed(TOOL, NAME, &["first-value"]);

    sync(&fixture, &[("GARBLES", "1")])
        .expect_refusal("a write the store changed")
        .says("did not return the value that was sent");

    assert_eq!(holds(&fixture), ["first-value", "sent-value!"]);
}

/// A two-way mapping keeps its agreement in the companion secret, follows the
/// side that moved, and the companion is not reported as a secret nobody
/// declared.
#[test]
fn a_two_way_agreement_lives_in_the_companion_and_is_not_lingering() {
    let mut fixture = declared("two-way", "agreed-value");
    fixture.store_settings_are(
        TARGET,
        json!({ "project": "p1", "region": "fr-par", "prefix": "/app/" }),
    );
    fixture.cloud_seed(TOOL, "/app/stray", &["nobodys-value"]);

    sync(&fixture, &[]).expect_success("the first two-way run");
    assert_eq!(holds(&fixture), ["agreed-value"]);
    let companion = "/app/db-safix-sync-state";
    let memory = fixture.cloud_holds(TOOL, companion).unwrap();
    assert!(!memory[0].contains("agreed-value"));

    run(&fixture, "audit", &[])
        .says("/app/stray")
        .silent_about(companion)
        .silent_about("agreed-value");

    fixture.cloud_seed(TOOL, NAME, &["agreed-value", "moved-there"]);
    sync(&fixture, &[]).expect_success("the run after the store moved");
    assert_eq!(fixture.value(ALICE_FILE, "db-password"), "moved-there");
}

/// A projection that leaves out where the store is, is refused before the
/// client is run.
#[test]
fn a_target_without_its_place_is_refused_before_the_client_runs() {
    let mut fixture = declared(PUSH, "unsent-value");
    fixture.store_settings_are(TARGET, json!({}));

    sync(&fixture, &[])
        .expect_refusal("a target that names no place")
        .says("`project` is null");

    assert_eq!(fixture.cloud_recorded(TOOL, "argv"), [] as [String; 0]);
}

/// A value over the store's limit is refused before anything is created.
#[test]
fn a_value_over_the_limit_is_refused_before_anything_is_sent() {
    let fixture = declared(PUSH, &"x".repeat(65_537));

    sync(&fixture, &[])
        .expect_refusal("a value the store cannot keep")
        .says("longer than 65536 bytes");

    nothing_was_written(&fixture);
    assert!(fixture.cloud_holds(TOOL, NAME).is_none());
}

/// A path and name another writer creates between this run's read and its write
/// is refused at the recheck, and the other writer's value is kept.
#[test]
fn a_secret_created_after_the_read_is_refused_at_the_recheck() {
    let fixture = declared(PUSH, "ours-value");

    sync(&fixture, &[("APPEARS", "/app/db=theirs-value")])
        .expect_refusal("a create onto a name another writer took")
        .says("changed after this run read it");

    assert_eq!(holds(&fixture), ["theirs-value"]);
    nothing_was_written(&fixture);
}

/// A path and name two secrets hold is refused, and neither is read.
#[test]
fn a_path_and_name_two_secrets_hold_is_refused() {
    let fixture = declared(PUSH, "unsent-value");
    fixture.cloud_seed(TOOL, NAME, &["one-of-two"]);

    sync(&fixture, &[("TWICE", NAME)])
        .expect_refusal("an address two secrets hold")
        .says("names 2 secrets");

    assert_eq!(ran(&fixture, "secret version access"), [] as [String; 0]);
    nothing_was_written(&fixture);
}

/// A second secret by the same path and name that appears with this run's own
/// create is found before a value is sent to either.
#[test]
fn a_second_secret_beside_the_created_one_is_refused_before_a_value_is_sent() {
    let fixture = declared(PUSH, "unsent-value");

    sync(&fixture, &[("TWICE", NAME)])
        .expect_refusal("a create that found company")
        .says("names 2 secrets");

    assert_eq!(ran(&fixture, "secret secret create").len(), 1);
    assert_eq!(ran(&fixture, "secret version create"), [] as [String; 0]);
}

/// A secret without a version, which a create stopped halfway leaves, is given
/// its version rather than created again.
#[test]
fn a_secret_without_a_version_is_given_one() {
    let fixture = declared(PUSH, "first-value");
    fixture.cloud_seed(TOOL, NAME, &[]);

    sync(&fixture, &[]).expect_success("a push onto an empty secret");

    assert_eq!(holds(&fixture), ["first-value"]);
    assert_eq!(ran(&fixture, "secret secret create"), [] as [String; 0]);
}

/// A secret whose versions expire once accessed is refused without reading one,
/// whether the secret or the version says so.
#[test]
fn a_secret_that_reading_would_spend_is_never_read() {
    for holder in ["secret", "version"] {
        let fixture = declared(PUSH, "ours-value");
        fixture.cloud_seed(TOOL, NAME, &["read-me-once"]);

        sync(&fixture, &[("SPENT", holder)])
            .expect_refusal("a secret that expires once accessed")
            .says("would spend it");

        assert_eq!(ran(&fixture, "secret version access"), [] as [String; 0]);
        nothing_was_written(&fixture);
    }
}

/// A secret whose latest version is disabled is left alone.
#[test]
fn a_disabled_version_is_not_superseded() {
    let fixture = declared(PUSH, "ours-value");
    fixture.cloud_seed(TOOL, NAME, &["turned-off"]);

    sync(&fixture, &[("STATUS", "disabled")])
        .expect_refusal("a push onto a disabled version")
        .says("its latest version is disabled");

    nothing_was_written(&fixture);
}

/// The CLI quotes a malformed secret key in its refusal, and safix does not.
#[test]
fn a_secret_key_the_client_quotes_is_not_repeated() {
    let fixture = declared(PUSH, "unsent-value");

    sync(&fixture, &[("BAD_KEY", "almost-a-real-key")])
        .expect_refusal("a client with a malformed key")
        .says("invalid secret key format")
        .says("scw login")
        .silent_about("almost-a-real-key");
}
