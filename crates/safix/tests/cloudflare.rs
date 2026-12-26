//! `safix sync` and `safix audit` with Cloudflare Secrets Store, driven against
//! a modelled curl and API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose header says where its
//! answers come from and what it fails a run on: the value anywhere but in a
//! request body, any other host, any option safix does not write, and any
//! request but a listing and a create. What this target shares with Fly.io is
//! pinned in `fly.rs` as well; here is what Cloudflare's answers change.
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

const ACCOUNT: &str = "985e105f4ecef8ad9ca31a8372d0c353";
const STORE: &str = "023e105f4ecef8ad9ca31a8372d0c353";

fn holder() -> String {
    format!("{ACCOUNT}/{STORE}")
}

fn path() -> String {
    format!("/accounts/{ACCOUNT}/secrets_store/stores/{STORE}/secrets")
}

fn listing(page: u8) -> String {
    format!(
        "GET {}?per_page=100&page={page}&order=name&direction=asc",
        path()
    )
}

/// alice's `db-password`, set to `value`, mapped to `DB` with `mode`; the store
/// holds `UNRELATED` and the stub refuses the value anywhere but in a request
/// body.
fn declared(mode: &str, value: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "cloudflare",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "account": ACCOUNT, "store": STORE, "name": "DB", "scopes": ["workers"] }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture.curl_seed(&holder(), &json!({ "UNRELATED": "kept" }));
    std::fs::write(fixture.curl_spool().join("forbidden"), value).unwrap();
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.curl_env("CLOUDFLARE_API_TOKEN");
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

/// `backup` creates an absent name with the value byte for byte and the
/// declared scopes, and leaves the store's other secrets alone.
#[test]
fn a_backup_creates_an_absent_name_with_the_exact_value_and_scopes() {
    let fixture = declared("backup", "s3\"cr\\et {{CLOUDFLARE_API_TOKEN}}\n");

    run(&fixture, &["sync", "cloudflare"], &[])
        .expect_success("a create in Secrets Store")
        .silent_about(CURL_FIXTURE_TOKEN);

    assert_eq!(
        fixture.curl_holds(&holder()),
        json!({ "UNRELATED": "kept", "DB": "s3\"cr\\et {{CLOUDFLARE_API_TOKEN}}\n" })
    );
    assert_eq!(fixture.curl_recorded("scopes"), [r#"["workers"]"#]);
    assert_eq!(
        fixture.curl_recorded("requests"),
        [listing(1), format!("POST {}", path())]
    );
    assert_eq!(
        fixture.curl_recorded("argv"),
        [
            "--disable --version",
            "--disable --config -",
            "--disable --config -"
        ]
    );
}

/// A name that only the listing's second page holds is found there, so no
/// create is sent for it.
#[test]
fn a_name_on_a_later_page_is_refused_and_no_create_is_sent() {
    let fixture = declared("backup", "ours-s3cret");
    let mut held: serde_json::Map<String, serde_json::Value> = (0..100)
        .map(|index| (format!("A{index:03}"), json!("kept")))
        .collect();
    held.insert("DB".to_owned(), json!("theirs"));
    let held = serde_json::Value::Object(held);
    fixture.curl_seed(&holder(), &held);

    run(&fixture, &["sync", "cloudflare"], &[])
        .expect_refusal("a backup onto a name the store has")
        .says("exists in cloudflare")
        .says("wrangler secrets-store secret update")
        .silent_about("another writer");

    assert_eq!(fixture.curl_holds(&holder()), held);
    assert_eq!(fixture.curl_recorded("requests"), [listing(1), listing(2)]);
}

/// A name another writer creates between the listing and the create is refused
/// by the service, and their value is untouched.
#[test]
fn a_name_created_after_the_listing_is_refused_by_the_create() {
    let fixture = declared("backup", "ours-s3cret");

    run(
        &fixture,
        &["sync", "cloudflare"],
        &[("SAFIX_CURL_STUB_APPEARS", "DB=theirs")],
    )
    .expect_refusal("a create onto a name another writer took")
    .says("another writer created it");

    assert_eq!(
        fixture.curl_holds(&holder()),
        json!({ "UNRELATED": "kept", "DB": "theirs" })
    );
}

/// A create refused with the same status and code as a taken name, for another
/// reason, is not read as one, and the answer that quotes the value is not
/// shown.
#[test]
fn a_create_refused_for_another_reason_is_not_a_taken_name() {
    let fixture = declared("backup", "ours-s3cret");

    run(
        &fixture,
        &["sync", "cloudflare"],
        &[("SAFIX_CURL_STUB_FAILS", "DB=400")],
    )
    .expect_refusal("a create Cloudflare refused")
    .says("status 400")
    .says("1003")
    .silent_about("exists in cloudflare")
    .silent_about("ours-s3cret");

    assert_eq!(
        fixture.curl_holds(&holder()),
        json!({ "UNRELATED": "kept" })
    );
}

/// A token Cloudflare refuses ends the run before any create, naming the
/// permission it needs.
#[test]
fn a_run_without_an_accepted_token_is_refused_naming_the_permission() {
    let fixture = declared("backup", "ours-s3cret");
    run(
        &fixture,
        &["sync", "cloudflare"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token Cloudflare refuses")
    .says("Account Secrets Store Edit")
    .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(fixture.curl_recorded("requests"), [listing(1)]);
}

/// Every mode that would replace or pull a value is refused before curl runs.
#[test]
fn every_mode_but_backup_is_refused_before_curl_runs() {
    for mode in ["safix-to-cloudflare", "cloudflare-to-safix", "two-way"] {
        let fixture = declared(mode, "ours-s3cret");
        run(&fixture, &["sync", "cloudflare"], &[])
            .expect_refusal(mode)
            .says("cannot honour")
            .says("never returns a stored value");
        assert!(fixture.curl_recorded("argv").is_empty(), "{mode}");
    }
}

/// `audit` says a name is absent or exists, and claims no agreement even where
/// the two sides hold the same value.
#[test]
fn an_audit_reports_presence_from_the_names_alone() {
    let fixture = declared("backup", "ours-s3cret");
    run(&fixture, &["audit", "cloudflare"], &[])
        .expect_refusal("an audit of an absent name")
        .says("1 diverged")
        .says("UNRELATED");

    fixture.curl_seed(&holder(), &json!({ "DB": "ours-s3cret" }));
    run(&fixture, &["audit", "cloudflare"], &[])
        .expect_refusal("an audit of a name that exists")
        .says("cannot compare it with its own")
        .says("0 agreeing");

    assert_eq!(fixture.curl_recorded("requests"), [listing(1), listing(1)]);
}
