//! `safix sync` and `safix audit` with Heroku config vars, driven against a
//! modelled curl and Platform API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose `curl_stub/heroku.rs` says
//! where its answers come from and which of them are assumptions. It fails a run
//! on the value anywhere but in a request body, on any other host, on any option
//! safix does not write, on a change without a condition and on a change that
//! removes a var. `harness::refuse_a_real_secret_server` holds every run to the
//! stub.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, CURL_FIXTURE_TOKEN, Fixture, Run};
use serde_json::{Value, json};

const VARS: &str = "GET /apps/web/config-vars";
const CHANGE: &str = "PATCH /apps/web/config-vars";
const NEWEST: &str = "GET /apps/web/releases";
const IGNORES: &str = "SAFIX_CURL_STUB_IGNORES_IF_MATCH";
const MEANWHILE: &str = "SAFIX_CURL_STUB_MEANWHILE";

/// alice's `db-password`, set to `value`, mapped to `DB` of the app `web` with
/// `mode`; the app has one release holding `vars`, and the stub refuses the
/// value anywhere but in a request body.
fn declared(mode: &str, value: &str, vars: &Value) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "heroku",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({ "app": "web", "name": "DB" }),
        &json!({}),
    );
    holds(&fixture, value);
    fixture.curl_seed("web", &json!({ "releases": [vars] }));
    fixture
}

/// Set safix's side, and refuse the value outside a request body from here on.
fn holds(fixture: &Fixture, value: &str) {
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    std::fs::create_dir_all(fixture.curl_spool()).unwrap();
    std::fs::write(fixture.curl_spool().join("forbidden"), value).unwrap();
}

/// A second mapping of the same app, of alice's `other` to `LATER`.
fn beside(fixture: &mut Fixture, mode: &str, value: &str) {
    fixture.seed_output("other", ALICE_FILE);
    fixture.seed_store_mapping(
        "heroku",
        "later",
        mode,
        ("alice", "other"),
        &json!({ "app": "web", "name": "LATER" }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "other"], value)
        .expect_success("seeding the second entry");
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let environment = fixture.curl_env("HEROKU_API_KEY");
    let mut borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    borrowed.extend_from_slice(switches);
    fixture.run_sync(arguments, "", &borrowed)
}

/// The vars of the app's newest release.
fn vars(fixture: &Fixture) -> Value {
    let held = fixture.curl_holds("web");
    held["releases"].as_array().unwrap().last().unwrap().clone()
}

fn releases(fixture: &Fixture) -> usize {
    fixture.curl_holds("web")["releases"]
        .as_array()
        .unwrap()
        .len()
}

/// A push sets the one var byte for byte in one release and sends no change but
/// that one, and a second run changes nothing.
#[test]
fn a_push_sets_one_var_in_one_release() {
    let value = "s3\"cr\\et $HOME {{HEROKU_API_KEY}} pässwörd\n";
    let fixture = declared(
        "safix-to-heroku",
        "earlier-s3cret",
        &json!({ "DB": "old", "UNRELATED": "kept-s3cret" }),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("setting safix's side");
    std::fs::write(fixture.curl_spool().join("forbidden"), value.trim_end()).unwrap();

    run(&fixture, &["sync", "heroku"], &[])
        .expect_success("a change in Heroku")
        .says("updated")
        .silent_about("UNRELATED")
        .silent_about("kept-s3cret")
        .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(
        vars(&fixture),
        json!({ "DB": value, "UNRELATED": "kept-s3cret" })
    );
    assert_eq!(releases(&fixture), 2);
    assert_eq!(
        fixture.curl_recorded("requests"),
        [VARS, NEWEST, VARS, CHANGE, NEWEST, VARS]
    );
    assert_eq!(fixture.curl_recorded("changes"), ["DB"]);

    run(&fixture, &["sync", "heroku"], &[])
        .expect_success("a second run")
        .says("unchanged");
    run(&fixture, &["audit", "heroku"], &[])
        .expect_success("an audit of agreeing sides")
        .silent_about("UNRELATED");
    assert_eq!(releases(&fixture), 2);
}

/// `backup` sets an absent var and leaves one that differs.
#[test]
fn a_backup_never_replaces_a_value() {
    let fixture = declared("backup", "ours-s3cret", &json!({}));
    run(&fixture, &["sync", "heroku"], &[]).expect_success("a var that was absent");
    assert_eq!(vars(&fixture), json!({ "DB": "ours-s3cret" }));

    fixture.curl_seed("web", &json!({ "releases": [{ "DB": "theirs" }] }));
    run(&fixture, &["sync", "heroku"], &[])
        .expect_refusal("a backup onto another value")
        .says("conflict");
    assert_eq!(vars(&fixture), json!({ "DB": "theirs" }));
}

/// A two-way mapping sets the value and its record in one release, follows
/// Heroku when it moves, and reports both sides moving as a conflict.
#[test]
fn a_two_way_mapping_sets_the_value_and_its_record_together() {
    let fixture = declared("two-way", "agreed-s3cret", &json!({}));
    run(&fixture, &["sync", "heroku"], &[]).expect_success("the first run");
    assert_eq!(releases(&fixture), 2);
    let mut held = vars(&fixture);
    let record = held["DB_SAFIX_SYNC_STATE"].as_str().unwrap();
    assert!(record.starts_with("safix-sync-v2 "), "{record}");

    held["DB"] = json!("moved\n");
    fixture.curl_seed("web", &json!({ "releases": [held] }));
    run(&fixture, &["sync", "heroku"], &[])
        .expect_success("a pull")
        .says("pulled");
    assert_eq!(fixture.exact_value(ALICE_FILE, "db-password"), "moved\n");

    let mut held = vars(&fixture);
    held["DB"] = json!("theirs");
    fixture.curl_seed("web", &json!({ "releases": [held] }));
    holds(&fixture, "ours-s3cret");
    run(&fixture, &["sync", "heroku"], &[])
        .expect_refusal("both sides moved")
        .says("conflict");
    assert_eq!(vars(&fixture)["DB"], json!("theirs"));
}

/// A var changed, removed or created by another writer after this run compared it
/// keeps what they did: a second look right before the change finds it, and a
/// change on a stale `ETag` is refused by Heroku.
#[test]
fn a_change_made_after_the_read_is_not_overwritten() {
    for moment in ["read", "change"] {
        for (before, theirs, after) in [
            (
                json!({ "DB": "old" }),
                "DB=theirs",
                json!({ "DB": "theirs" }),
            ),
            (json!({ "DB": "old" }), "DB=", json!({})),
            (json!({}), "DB=theirs", json!({ "DB": "theirs" })),
        ] {
            let fixture = declared("safix-to-heroku", "ours-s3cret", &before);
            run(
                &fixture,
                &["sync", "heroku"],
                &[(MEANWHILE, &format!("{moment}:{theirs}"))],
            )
            .expect_refusal(theirs)
            .says("nothing was written to heroku at 'web/DB'")
            .says("safix sync heroku");
            assert_eq!(vars(&fixture), after);
            assert_eq!(releases(&fixture), 2);
            assert_eq!(
                fixture.curl_recorded("changes").len(),
                usize::from(moment == "change")
            );

            run(&fixture, &["sync", "heroku"], &[]).expect_success("a run over what is there now");
            assert_eq!(vars(&fixture)["DB"], json!("ours-s3cret"));
        }
    }
}

/// Where Heroku takes a change on a stale `ETag`, the value it replaced is found
/// in the app's releases and named with the release that kept it, and the run
/// makes no other change to the app.
#[test]
fn a_stale_etag_heroku_takes_is_reported_with_the_release_that_kept_the_value() {
    for (theirs, said) in [("DB=theirs", "holds a value"), ("DB=", "holds no such var")] {
        let mut fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
        beside(&mut fixture, "safix-to-heroku", "more-s3cret");
        run(
            &fixture,
            &["sync", "heroku"],
            &[(IGNORES, "1"), (MEANWHILE, &format!("change:{theirs}"))],
        )
        .expect_refusal(theirs)
        .says("another writer changed the var at the same time")
        .says(said)
        .says("heroku releases:info v2 --app web --shell")
        .says("1 updated")
        .says("1 refused")
        .silent_about("theirs");
        assert_eq!(fixture.curl_recorded("changes"), ["DB LATER"]);
    }
}

/// Another writer's change to another var is refused on its stale `ETag` too,
/// and where Heroku takes safix's change all the same, neither replaced the
/// other's.
#[test]
fn a_change_to_another_var_at_the_same_time_loses_nothing() {
    let other = [(MEANWHILE, "change:OTHER=x")];
    let fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    run(&fixture, &["sync", "heroku"], &other)
        .expect_refusal("another var changed")
        .says("Heroku refused safix's change")
        .silent_about("OTHER");
    assert_eq!(vars(&fixture), json!({ "DB": "old", "OTHER": "x" }));

    let fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    run(&fixture, &["sync", "heroku"], &[other[0], (IGNORES, "1")])
        .expect_success("a release of another var")
        .silent_about("OTHER");
    assert_eq!(vars(&fixture), json!({ "DB": "ours-s3cret", "OTHER": "x" }));
}

/// A change that leaves no release, one that is stored differently and an
/// answer without an `ETag` are each reported rather than taken for done.
#[test]
fn a_change_that_cannot_be_shown_is_reported() {
    let fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_NO_RELEASE", "1")],
    )
    .expect_refusal("a change without a release")
    .says("lists no release made by it");

    let fixture = declared("safix-to-heroku", "earlier-s3cret", &json!({ "DB": "old" }));
    fixture
        .run_with(&["set", "alice", "db-password"], "ours-s3cret\n")
        .expect_success("setting safix's side");
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_TRIMS", "1")],
    )
    .expect_refusal("a value stored without its line break")
    .says("did not return what was sent");

    let fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_NO_ETAG", "1")],
    )
    .expect_refusal("vars without an ETag")
    .says("gave no ETag");
    assert_eq!(fixture.curl_recorded("changes"), Vec::<String>::new());
}

/// The pushes of one app are one change and one restart, a var that moved or a
/// value that cannot be sent is left out of it alone, and another app is
/// changed by itself.
#[test]
fn the_vars_of_one_app_are_set_in_one_change() {
    let mut fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    beside(&mut fixture, "backup", "more-s3cret");
    run(&fixture, &["sync", "heroku"], &[])
        .expect_success("two vars of one app")
        .says("2 updated");
    assert_eq!(
        vars(&fixture),
        json!({ "DB": "ours-s3cret", "LATER": "more-s3cret" })
    );
    assert_eq!(releases(&fixture), 2);

    let mut fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    beside(&mut fixture, "backup", "more-s3cret");
    run(
        &fixture,
        &["sync", "heroku"],
        &[(MEANWHILE, "read:DB=theirs")],
    )
    .expect_refusal("one var of two moved")
    .says("1 updated")
    .says("1 refused")
    .says("nothing was written to heroku at 'web/DB'");
    assert_eq!(
        vars(&fixture),
        json!({ "DB": "theirs", "LATER": "more-s3cret" })
    );

    let mut fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    beside(&mut fixture, "backup", "nul\0byte");
    run(&fixture, &["sync", "heroku"], &[])
        .expect_refusal("one value of two cannot be sent")
        .says("1 updated")
        .says("1 refused");
    assert_eq!(vars(&fixture), json!({ "DB": "ours-s3cret" }));

    let mut fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    fixture.seed_store_mapping(
        "heroku",
        "worker",
        "backup",
        ("alice", "db-password"),
        &json!({ "app": "worker", "name": "DB" }),
        &json!({}),
    );
    fixture.curl_seed("worker", &json!({ "releases": [{}] }));
    run(&fixture, &["sync", "heroku"], &[])
        .expect_success("two apps")
        .says("2 updated");
    assert_eq!(fixture.curl_recorded("changes"), ["DB", "DB"]);
}

/// A token that may not read, an app that is not there and a refused token are
/// each an error, and no var is taken for an absent one.
#[test]
fn a_read_that_fails_is_never_absence() {
    let fixture = declared("backup", "ours-s3cret", &json!({}));
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_FORBIDS", "1")],
    )
    .expect_refusal("a token that may not read the app")
    .says("1 not judged")
    .says("status 403 (forbidden)");
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token Heroku refuses")
    .says("heroku auth:token")
    .silent_about(CURL_FIXTURE_TOKEN);
    std::fs::remove_file(fixture.curl_spool().join("held/web")).unwrap();
    run(&fixture, &["sync", "heroku"], &[])
        .expect_refusal("an app that is not there")
        .says("1 not judged")
        .says("status 404 (not_found)");
    assert_eq!(fixture.curl_recorded("changes"), Vec::<String>::new());
}

/// A refused change is reported by its status and Heroku's word for it, without
/// the message that quotes the value.
#[test]
fn a_refused_change_does_not_show_the_value() {
    let fixture = declared("safix-to-heroku", "ours-s3cret", &json!({ "DB": "old" }));
    run(
        &fixture,
        &["sync", "heroku"],
        &[("SAFIX_CURL_STUB_FAILS", "DB=422")],
    )
    .expect_refusal("a change Heroku refused")
    .says("status 422 (invalid_params)")
    .silent_about("ours-s3cret");
    assert_eq!(vars(&fixture), json!({ "DB": "old" }));
}

/// A name Heroku keeps for itself is refused before curl runs.
#[test]
fn a_name_heroku_reserves_is_refused_before_curl_runs() {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "heroku",
        "db",
        "backup",
        ("alice", "db-password"),
        &json!({ "app": "web", "name": "HEROKU_SLUG_COMMIT" }),
        &json!({}),
    );
    run(&fixture, &["sync", "heroku"], &[])
        .expect_refusal("a reserved name")
        .says("which Heroku reserves");
    assert_eq!(fixture.curl_recorded("argv"), Vec::<String>::new());
}
