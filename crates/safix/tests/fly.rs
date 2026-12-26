//! `safix sync` and `safix audit` with Fly.io app secrets, driven against a
//! modelled curl and Machines API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose header says where its
//! answers come from. It fails any run whose argument vector, environment or
//! configuration carries a line of its spool's `forbidden` file anywhere but in
//! the request body, any host but Fly's, any option safix does not write, and
//! any request but a listing and a create that replaces nothing. So a run that
//! succeeds here put the value nowhere else.
//! `harness::refuse_a_real_secret_server` holds every run to the stub.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, CURL_FIXTURE_TOKEN, Fixture, Run};
use serde_json::json;

const LISTING: &str = "GET /v1/apps/web/secrets";
const CREATE: &str = "POST /v1/apps/web/secrets/DB/create";

/// alice's `db-password`, set to `value`, mapped to `DB` in the app `web` with
/// `mode`; the app holds `UNRELATED` and the stub refuses the value anywhere
/// but in a request body.
fn declared(mode: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "fly",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "app": "web", "name": "DB" }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture.curl_seed("web", &json!({ "UNRELATED": "kept" }));
    std::fs::write(fixture.curl_spool().join("forbidden"), value).unwrap();
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.curl_env("FLY_API_TOKEN");
    environment.extend(
        switches
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_sync(arguments, "", &borrowed)
}

/// `backup` creates an absent name with the value byte for byte, and leaves
/// the app's other secrets alone.
#[test]
fn a_backup_creates_an_absent_name_with_the_exact_value() {
    let fixture = declared("backup", "s3\"cr\\et {{FLY_API_TOKEN}}\n");

    run(&fixture, &["sync", "fly"], &[])
        .expect_success("a create in Fly")
        .silent_about(CURL_FIXTURE_TOKEN);

    assert_eq!(
        fixture.curl_holds("web"),
        json!({ "UNRELATED": "kept", "DB": "s3\"cr\\et {{FLY_API_TOKEN}}\n" })
    );
    assert_eq!(fixture.curl_recorded("requests"), [LISTING, CREATE]);
    assert_eq!(
        fixture.curl_recorded("argv"),
        [
            "--disable --version",
            "--disable --config -",
            "--disable --config -"
        ]
    );
}

/// A name the listing holds is refused with the command that replaces it, and
/// no create is sent.
#[test]
fn a_name_that_exists_is_refused_and_no_create_is_sent() {
    let fixture = declared("backup", "ours-s3cret");
    fixture.curl_seed("web", &json!({ "DB": "theirs" }));

    run(&fixture, &["sync", "fly"], &[])
        .expect_refusal("a backup onto a name the app has")
        .says("'web/DB' exists in fly")
        .says("fly secrets set DB=- --app web --stage")
        .silent_about("another writer");

    assert_eq!(fixture.curl_holds("web"), json!({ "DB": "theirs" }));
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
}

/// A name another writer creates between the listing and the create is refused
/// by the service, and their value is untouched.
#[test]
fn a_name_created_after_the_listing_is_refused_by_the_create() {
    let fixture = declared("backup", "ours-s3cret");

    run(
        &fixture,
        &["sync", "fly"],
        &[("SAFIX_CURL_STUB_APPEARS", "DB=theirs")],
    )
    .expect_refusal("a create onto a name another writer took")
    .says("another writer created it");

    assert_eq!(
        fixture.curl_holds("web"),
        json!({ "UNRELATED": "kept", "DB": "theirs" })
    );
    assert_eq!(fixture.curl_recorded("requests"), [LISTING, CREATE]);
}

/// A create that fails for any reason but a taken name is refused by its
/// status, without the answer that quotes the value, and no other create is
/// sent.
#[test]
fn a_failed_create_stops_every_later_one_and_its_answer_is_not_shown() {
    let mut fixture = declared("backup", "ours-s3cret");
    fixture.seed_output("other", ALICE_FILE);
    fixture.seed_store_mapping(
        "fly",
        "later",
        "backup",
        ("alice", "other"),
        &json!({ "app": "web", "name": "LATER" }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "other"], "another-value")
        .expect_success("seeding the second entry");

    run(
        &fixture,
        &["sync", "fly"],
        &[("SAFIX_CURL_STUB_FAILS", "DB=422")],
    )
    .expect_refusal("a create Fly refused")
    .says("status 422")
    .says("an earlier create in this run failed")
    .silent_about("ours-s3cret");

    assert_eq!(fixture.curl_holds("web"), json!({ "UNRELATED": "kept" }));
    assert_eq!(fixture.curl_recorded("requests"), [LISTING, CREATE]);
}

/// Without a token, or with one Fly refuses, no mapping is read and the
/// refusal names the command that makes one.
#[test]
fn a_run_without_an_accepted_token_is_refused_naming_the_command() {
    let fixture = declared("backup", "ours-s3cret");
    run(
        &fixture,
        &["sync", "fly"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token Fly refuses")
    .says("fly tokens create deploy --app web")
    .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);

    let fixture = declared("backup", "ours-s3cret");
    let environment: Vec<(String, String)> = fixture
        .curl_env("FLY_API_TOKEN")
        .into_iter()
        .filter(|(name, _)| name != "FLY_API_TOKEN")
        .collect();
    let borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture
        .run_sync(&["sync", "fly"], "", &borrowed)
        .expect_refusal("a run with no token")
        .says("fly tokens create deploy --app web")
        .says("import fail, not set");
    assert_eq!(fixture.curl_recorded("requests"), [""; 0]);
}

/// A curl older than the first that reads a variable by itself is refused
/// before it is given a request.
#[test]
fn a_curl_too_old_to_read_the_token_itself_is_refused() {
    let fixture = declared("backup", "ours-s3cret");

    run(
        &fixture,
        &["sync", "fly"],
        &[("SAFIX_CURL_STUB_VERSION", "8.2.1")],
    )
    .expect_refusal("a curl without --variable")
    .says("8.3.0 or later")
    .says("curl 8.2.1");

    assert_eq!(fixture.curl_recorded("argv"), ["--disable --version"]);
}

/// Every mode that would replace or pull a value is refused before curl runs.
#[test]
fn every_mode_but_backup_is_refused_before_curl_runs() {
    for mode in ["safix-to-fly", "fly-to-safix", "two-way"] {
        let fixture = declared(mode, "ours-s3cret");
        run(&fixture, &["sync", "fly"], &[])
            .expect_refusal(mode)
            .says("cannot honour")
            .says("never returns a stored value");
        assert!(fixture.curl_recorded("argv").is_empty(), "{mode}");
    }
}

/// A value holding a NUL byte, or bytes that are not text, is refused before
/// anything is sent for it.
#[test]
fn a_value_an_app_could_not_read_whole_is_refused_before_sending() {
    let fixture = declared("backup", "before\0after");
    run(&fixture, &["sync", "fly"], &[])
        .expect_refusal("a value with a NUL byte")
        .says("NUL byte");
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
}

/// `audit` says a name is absent or exists, compares no value, writes nothing
/// and names the secrets no mapping declares.
#[test]
fn an_audit_reports_presence_from_the_names_alone() {
    let fixture = declared("backup", "ours-s3cret");
    run(&fixture, &["audit", "fly"], &[])
        .expect_refusal("an audit of an absent name")
        .says("1 diverged")
        .says("web/UNRELATED")
        .silent_about("cannot compare");

    // The same value on both sides: a report of agreement would be a claim
    // safix cannot make.
    fixture.curl_seed("web", &json!({ "DB": "ours-s3cret" }));
    run(&fixture, &["audit", "fly"], &[])
        .expect_refusal("an audit of a name that exists")
        .says("cannot compare it with its own")
        .says("0 agreeing");

    assert_eq!(fixture.curl_recorded("requests"), [LISTING, LISTING]);
}

/// An app Fly will not list leaves its own mappings unjudged, with nothing
/// sent for them, and says which status refused it.
#[test]
fn an_app_that_cannot_be_listed_is_not_judged() {
    let mut fixture = declared("backup", "ours-s3cret");
    fixture.seed_output("other", ALICE_FILE);
    fixture.seed_store_mapping(
        "fly",
        "elsewhere",
        "backup",
        ("alice", "other"),
        &json!({ "app": "absent", "name": "DB" }),
        &json!({}),
    );

    run(&fixture, &["sync", "fly"], &[])
        .expect_refusal("a run over an app Fly does not list")
        .says("1 updated")
        .says("1 not judged")
        .says("status 404");

    assert_eq!(fixture.curl_holds("web")["DB"], json!("ours-s3cret"));
}
