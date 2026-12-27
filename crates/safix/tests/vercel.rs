//! `safix sync` and `safix audit` with Vercel sensitive environment variables,
//! driven against a modelled curl and API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose header says where its
//! answers come from and what it fails a run on: the value anywhere but in a
//! request body, `upsert`, and any request but a listing and a create.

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

const LISTING: &str = "GET /v10/projects/web/env?teamId=team_a1";
const CREATE: &str = "POST /v10/projects/web/env?teamId=team_a1";
const HOLDER: &str = "team_a1/web";

/// alice's `db-password`, set to `value`, mapped with `mode` to `DB` for
/// `targets` and `branch`, over a project holding `envs`.
fn scoped(mode: &str, value: &str, targets: &Value, branch: &Value, envs: &Value) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "vercel",
        "db",
        mode,
        ("alice", "db-password"),
        &json!({
            "team": "team_a1", "project": "web", "name": "DB",
            "targets": targets, "branch": branch,
        }),
        &json!({}),
    );
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture.curl_seed(
        HOLDER,
        &json!({ "envs": envs, "hiddenProductionEnvCount": 0 }),
    );
    std::fs::write(fixture.curl_spool().join("forbidden"), value).unwrap();
    fixture
}

/// The same for `production` and `preview`, over a project with one variable
/// of another name.
fn declared(mode: &str, value: &str) -> Fixture {
    scoped(
        mode,
        value,
        &json!(["preview", "production"]),
        &Value::Null,
        &json!([variable("OTHER", &["production"], None)]),
    )
}

fn variable(key: &str, targets: &[&str], branch: Option<&str>) -> Value {
    let mut held = json!({ "key": key, "type": "sensitive", "target": targets, "value": "theirs" });
    if let Some(branch) = branch {
        held["gitBranch"] = json!(branch);
    }
    held
}

fn envs(fixture: &Fixture) -> Vec<Value> {
    fixture.curl_holds(HOLDER)["envs"]
        .as_array()
        .unwrap()
        .clone()
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let mut environment = fixture.curl_env("VERCEL_TOKEN");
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

/// `backup` creates an absent variable as a sensitive one, with the value byte
/// for byte and the declared environments, and leaves the others alone.
#[test]
fn a_backup_creates_an_absent_variable_with_the_exact_value_and_environments() {
    let value = "s3\"cr\\et {{VERCEL_TOKEN}}\n";
    let fixture = declared("backup", value);

    run(&fixture, &["sync", "vercel"], &[])
        .expect_success("a create in Vercel")
        .silent_about(CURL_FIXTURE_TOKEN);

    assert_eq!(
        envs(&fixture),
        [
            variable("OTHER", &["production"], None),
            json!({
                "key": "DB", "type": "sensitive",
                "target": ["production", "preview"], "value": value,
            }),
        ]
    );
    assert_eq!(fixture.curl_recorded("requests"), [LISTING, CREATE]);
}

/// A variable that exists for one of the declared environments takes the
/// name, and no create is sent.
#[test]
fn an_overlap_in_one_environment_is_a_variable_that_exists() {
    let held = json!([variable("DB", &["preview", "development"], None)]);
    let fixture = scoped(
        "backup",
        "ours-s3cret",
        &json!(["production", "preview"]),
        &Value::Null,
        &held,
    );
    run(&fixture, &["sync", "vercel"], &[])
        .expect_refusal("a variable that covers preview")
        .says("exists in vercel")
        .says("vercel env update DB --environment production --project web --scope team_a1");
    assert_eq!(json!(envs(&fixture)), held);
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
}

/// One variable for every branch and one for a single branch are two, so
/// either is created beside the other, and a second one for the branch is not.
#[test]
fn a_branch_scoped_variable_and_a_general_one_do_not_take_each_others_name() {
    let general = variable("DB", &["preview"], None);
    let branch = variable("DB", &["preview"], Some("feature-1"));
    for (declared, held) in [(json!("feature-1"), &general), (Value::Null, &branch)] {
        let fixture = scoped(
            "backup",
            "ours-s3cret",
            &json!(["preview"]),
            &declared,
            &json!([held]),
        );
        run(&fixture, &["sync", "vercel"], &[]).expect_success("a create beside the other");
        let after = envs(&fixture);
        assert_eq!(&after[0], held);
        assert_eq!(after[1]["value"], "ours-s3cret");
        assert_eq!(after[1]["gitBranch"], declared);
    }

    let fixture = scoped(
        "backup",
        "ours-s3cret",
        &json!(["preview"]),
        &json!("feature-1"),
        &json!([general, branch]),
    );
    run(&fixture, &["sync", "vercel"], &[])
        .expect_refusal("a branch that has the variable")
        .says("--git-branch feature-1");
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
}

/// A variable another writer creates after the listing is refused by the
/// service, and theirs is untouched.
#[test]
fn a_variable_created_after_the_listing_is_refused_by_the_create() {
    let fixture = declared("backup", "ours-s3cret");
    run(
        &fixture,
        &["sync", "vercel"],
        &[("SAFIX_CURL_STUB_APPEARS", "DB=theirs")],
    )
    .expect_refusal("a create onto a variable another writer took")
    .says("another writer created it")
    .silent_about("ours-s3cret");
    assert_eq!(envs(&fixture)[1], variable("DB", &["production"], None));
}

/// A 403 is a variable that exists, a token that may not, or neither, by the
/// code in its body alone.
#[test]
fn each_kind_of_403_is_reported_as_what_its_code_says() {
    let refused = |rule: &str| {
        let fixture = declared("backup", "ours-s3cret");
        let ran = run(
            &fixture,
            &["sync", "vercel", "--json"],
            &[("SAFIX_CURL_STUB_REFUSES", rule)],
        );
        assert_eq!(envs(&fixture).len(), 1);
        let mapping = ran.json()["targets"]["vercel"]["mappings"][0].clone();
        assert_eq!(mapping["outcome"], "refused");
        let message = mapping["refusal"]["message"].as_str().unwrap().to_owned();
        assert!(!message.contains("ours-s3cret"), "{message}");
        (mapping["refusal"]["code"].clone(), message)
    };
    let (code, _) = refused("403=ENV_ALREADY_EXISTS");
    assert_eq!(code, "safix::secret_store_name_exists");
    let (code, _) = refused("403=forbidden");
    assert_eq!(code, "safix::secret_store_signed_out");
    let (code, message) = refused("403=something_new");
    assert_eq!(code, "safix::secret_store_command_failed");
    assert!(message.contains("something_new"), "{message}");
}

/// A listing that says it is not whole judges nothing, so an audit does not
/// call the variable absent and a sync creates nothing.
#[test]
fn a_partial_listing_is_never_read_as_absence() {
    for partial in [
        json!({ "envs": [], "hiddenProductionEnvCount": 1 }),
        json!({ "envs": [], "pagination": { "count": 0, "next": 1_700_000_000, "prev": null } }),
        json!({ "envs": [] }),
    ] {
        for verb in ["audit", "sync"] {
            let fixture = declared("backup", "ours-s3cret");
            fixture.curl_seed(HOLDER, &partial);
            run(&fixture, &[verb, "vercel"], &[])
                .expect_refusal("a partial listing")
                .says("cannot tell whether the variable exists")
                .silent_about("sync vercel db");
            assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
        }
    }
}

/// A token Vercel refuses ends the run before any create.
#[test]
fn a_run_without_an_accepted_token_is_refused_naming_the_variable() {
    let fixture = declared("backup", "ours-s3cret");
    run(
        &fixture,
        &["sync", "vercel"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token Vercel refuses")
    .says("export VERCEL_TOKEN=")
    .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(fixture.curl_recorded("requests"), [LISTING]);
}

/// An answer lost after the create was sent is an error, and the next run
/// finds the variable rather than creating a second.
#[test]
fn an_answer_that_is_lost_is_an_error_and_the_next_run_finds_the_variable() {
    let fixture = declared("backup", "ours-s3cret");
    run(
        &fixture,
        &["sync", "vercel"],
        &[("SAFIX_CURL_STUB_LOSES_ANSWER", "1")],
    )
    .expect_refusal("an answer that never came")
    .says("Operation timed out");
    run(&fixture, &["sync", "vercel"], &[])
        .expect_refusal("the run after it")
        .says("exists in vercel");
    assert_eq!(envs(&fixture).len(), 2);
}

/// Every mode that would replace or pull a value is refused before curl runs.
#[test]
fn every_mode_but_backup_is_refused_before_curl_runs() {
    for mode in ["safix-to-vercel", "vercel-to-safix", "two-way"] {
        let fixture = declared(mode, "ours-s3cret");
        run(&fixture, &["sync", "vercel"], &[])
            .expect_refusal(mode)
            .says("cannot honour")
            .says("never returns a sensitive value");
        assert!(fixture.curl_recorded("argv").is_empty(), "{mode}");
    }
}

/// `audit` says a variable is absent or exists, claims no agreement, and names
/// the ones no mapping declares.
#[test]
fn an_audit_reports_presence_from_the_names_alone() {
    let fixture = declared("backup", "ours-s3cret");
    run(&fixture, &["audit", "vercel"], &[])
        .expect_refusal("an audit of an absent variable")
        .says("1 diverged")
        .says("team_a1/web/OTHER@production");

    let held = json!([variable("DB", &["preview"], None)]);
    fixture.curl_seed(
        HOLDER,
        &json!({ "envs": held, "hiddenProductionEnvCount": 0 }),
    );
    run(&fixture, &["audit", "vercel"], &[])
        .expect_refusal("an audit of a variable that exists")
        .says("cannot compare it with its own")
        .says("0 agreeing")
        .silent_about("DB@preview");
}
