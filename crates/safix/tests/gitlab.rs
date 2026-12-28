//! `safix sync` and `safix audit` with GitLab CI/CD variables, driven against a
//! modelled curl and API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose `curl_stub/gitlab.rs` says
//! where its answers come from. It fails a run on the value anywhere but in a
//! request body, on any other host, on any option safix does not write, on a
//! create of a masked value GitLab would refuse, and on any request but a read,
//! a listing and a create. `harness::refuse_a_real_secret_server` holds every
//! run to the stub.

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

const PROJECT: &str = "projects/acme/shop";
const READ: &str = "GET /projects/acme%2Fshop/variables/DB?filter%5Benvironment_scope%5D=%2A";
const CREATE: &str = "POST /projects/acme%2Fshop/variables";

/// A store half naming `DB` in the project `acme/shop`, with `changes` over it.
fn side(changes: &Value) -> Value {
    let mut side = json!({
        "project": "acme/shop", "group": null, "key": "DB", "environment": "*",
        "protected": false, "masked": false, "hidden": false,
    });
    for (name, value) in changes.as_object().unwrap() {
        side[name] = value.clone();
    }
    side
}

/// A variable as GitLab holds it, with `changes` over it.
fn variable(key: &str, scope: &str, value: &str, changes: &Value) -> Value {
    let mut variable = json!({
        "key": key, "environment_scope": scope, "value": value, "variable_type": "env_var",
        "protected": false, "masked": false, "hidden": false, "raw": true, "description": null,
    });
    for (name, value) in changes.as_object().unwrap() {
        variable[name] = value.clone();
    }
    variable
}

/// alice's `db-password`, set to `value` where there is one, mapped with `mode`
/// to the variable `changes` describe; the project is there and holds nothing,
/// and the stub refuses the value anywhere but in a request body.
fn declared(mode: &str, value: Option<&str>, changes: &Value) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output("db-password", ALICE_FILE);
    fixture.seed_store_mapping(
        "gitlab",
        "db",
        mode,
        ("alice", "db-password"),
        &side(changes),
        &json!({}),
    );
    fixture.store_settings_are(
        "gitlab",
        json!({ "address": "https://gitlab.example.com", "prefix": null }),
    );
    fixture.curl_seed(PROJECT, &json!({}));
    if let Some(value) = value {
        fixture
            .run_with(&["set", "alice", "db-password"], value)
            .expect_success("seeding safix's side");
        std::fs::write(fixture.curl_spool().join("forbidden"), value).unwrap();
    }
    fixture
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let environment = fixture.curl_env("GITLAB_TOKEN");
    let mut borrowed: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    borrowed.extend_from_slice(switches);
    fixture.run_sync(arguments, "", &borrowed)
}

fn wrote(fixture: &Fixture) -> bool {
    fixture
        .curl_recorded("requests")
        .iter()
        .any(|request| !request.starts_with("GET "))
}

/// `backup` creates an absent variable with the value byte for byte and raw, so
/// GitLab expands no `$` in it, and a second run finds the two sides agreeing.
#[test]
fn a_backup_creates_an_absent_variable_with_the_exact_value() {
    let value = "s3\"cr\\et $HOME ${OTHER} {{GITLAB_TOKEN}} pässwörd\nzweite Zeile\n";
    let fixture = declared("backup", None, &json!({}));
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    std::fs::write(fixture.curl_spool().join("forbidden"), "zweite Zeile").unwrap();

    run(&fixture, &["sync", "gitlab"], &[])
        .expect_success("a create in GitLab")
        .says("updated")
        .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(
        fixture.curl_holds(PROJECT),
        json!({ "DB@*": variable("DB", "*", value, &json!({})) })
    );
    assert_eq!(fixture.curl_recorded("requests"), [READ, CREATE, READ]);

    run(&fixture, &["sync", "gitlab"], &[])
        .expect_success("a second run")
        .says("unchanged");
    run(&fixture, &["audit", "gitlab"], &[]).expect_success("an audit of agreeing sides");
}

/// The switches a mapping declares are the ones the variable is created with,
/// and its scope is part of what it is created as.
#[test]
fn a_create_carries_the_declared_switches_and_scope() {
    let fixture = declared(
        "backup",
        Some("ours-s3cret"),
        &json!({ "environment": "review/*", "protected": true, "masked": true }),
    );
    run(&fixture, &["sync", "gitlab"], &[]).expect_success("a protected and masked create");
    assert_eq!(
        fixture.curl_holds(PROJECT),
        json!({ "DB@review/*": variable(
            "DB", "review/*", "ours-s3cret", &json!({ "protected": true, "masked": true })
        ) })
    );
}

/// The same key in another environment scope is another variable: it does not
/// stop a create, is not read for one, and is left as it is.
#[test]
fn the_same_key_in_another_scope_is_another_variable() {
    let fixture = declared(
        "backup",
        Some("ours-s3cret"),
        &json!({ "environment": "production" }),
    );
    let theirs = variable("DB", "*", "theirs", &json!({}));
    fixture.curl_seed(PROJECT, &json!({ "DB@*": theirs }));

    run(&fixture, &["sync", "gitlab"], &[]).expect_success("a create beside another scope");
    assert_eq!(
        fixture.curl_holds(PROJECT),
        json!({
            "DB@*": theirs,
            "DB@production": variable("DB", "production", "ours-s3cret", &json!({})),
        })
    );
}

/// A variable that is there with another value is a conflict, and one another
/// writer creates after this run looked is refused by GitLab; theirs stays.
#[test]
fn a_taken_key_keeps_the_value_it_has() {
    let fixture = declared("backup", Some("ours-s3cret"), &json!({}));
    let theirs = variable("DB", "*", "theirs", &json!({}));
    fixture.curl_seed(PROJECT, &json!({ "DB@*": theirs }));
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_refusal("a backup onto another value")
        .says("conflict");
    assert!(!wrote(&fixture));

    fixture.curl_seed(PROJECT, &json!({}));
    run(
        &fixture,
        &["sync", "gitlab"],
        &[("SAFIX_CURL_STUB_APPEARS", "DB@*=theirs")],
    )
    .expect_refusal("a create of a key another writer took")
    .says("another writer has created it since")
    .says("safix sync gitlab");
    assert_eq!(
        fixture.curl_holds(PROJECT)["DB@*"]["value"],
        json!("theirs")
    );
}

/// A group's variables are reached the same way.
#[test]
fn a_group_variable_is_created_and_read() {
    let fixture = declared(
        "backup",
        Some("ours-s3cret"),
        &json!({ "project": null, "group": "acme/platform" }),
    );
    fixture.curl_seed("groups/acme/platform", &json!({}));
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_success("a create in a group")
        .says("groups/acme/platform#DB@*");
    assert_eq!(
        fixture.curl_holds("groups/acme/platform")["DB@*"]["value"],
        json!("ours-s3cret")
    );
}

/// `gitlab-to-safix` takes the stored text, and refuses a variable that is not
/// there, is empty or is hidden without writing on either side.
#[test]
fn a_pull_takes_the_stored_text_and_refuses_what_has_none() {
    let fixture = declared("gitlab-to-safix", None, &json!({}));
    let text = "at-${HOST} pässwörd\n";
    fixture.curl_seed(
        PROJECT,
        &json!({ "DB@*": variable("DB", "*", text, &json!({ "raw": false })) }),
    );
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_success("a pull")
        .says("pulled");
    assert_eq!(fixture.exact_value(ALICE_FILE, "db-password"), text);

    for (held, said) in [
        (json!({}), "holds no secret"),
        (
            json!({ "DB@*": variable("DB", "*", "", &json!({})) }),
            "holds no value",
        ),
        (
            json!({ "DB@*": variable("DB", "*", "x", &json!({ "hidden": true, "masked": true })) }),
            "is hidden",
        ),
    ] {
        fixture.curl_seed(PROJECT, &held);
        run(&fixture, &["sync", "gitlab"], &[])
            .expect_refusal(said)
            .says(said);
        assert_eq!(fixture.exact_value(ALICE_FILE, "db-password"), text);
    }
    assert!(!wrote(&fixture));
}

/// A hidden variable is created and claimed to be there alone: no later run
/// writes to it, and an audit says that it cannot be compared.
#[test]
fn a_hidden_variable_is_created_and_never_claimed_to_agree() {
    let fixture = declared("backup", Some("ours-s3cret"), &json!({ "hidden": true }));
    run(&fixture, &["sync", "gitlab"], &[]).expect_success("a hidden create");
    let made = fixture.curl_holds(PROJECT);
    assert_eq!(
        made["DB@*"],
        variable(
            "DB",
            "*",
            "ours-s3cret",
            &json!({ "hidden": true, "masked": true })
        )
    );

    run(&fixture, &["audit", "gitlab"], &[])
        .expect_refusal("an audit of a hidden variable")
        .says("GitLab never returns the value of one")
        .says("0 agreeing");
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_refusal("a second run over a hidden variable")
        .says("the variable is there, hidden");
    assert_eq!(fixture.curl_holds(PROJECT), made);
}

/// A value GitLab would not mask is refused before anything is sent for it.
#[test]
fn a_value_gitlab_would_not_mask_is_never_sent() {
    for (value, changes) in [
        ("seven77", json!({ "masked": true })),
        ("ours-s3cret\n", json!({ "masked": true })),
        ("two words", json!({ "hidden": true })),
    ] {
        let fixture = declared("backup", None, &changes);
        fixture
            .run_with(&["set", "alice", "db-password"], value)
            .expect_success("seeding safix's side");
        run(&fixture, &["sync", "gitlab"], &[])
            .expect_refusal("a value that cannot be masked")
            .says("at least 8 characters")
            .silent_about(value.trim());
        assert!(!wrote(&fixture));
    }
}

/// A parameter this GitLab does not know, or does not grant, is created without
/// it all the same, which is reported with what the variable became.
#[test]
fn a_switch_gitlab_dropped_is_reported() {
    for (dropped, said) in [
        ("masked_and_hidden", "with its value readable"),
        ("environment_scope", "for the environment scope '*'"),
        ("raw", "with the $ references in it expanded"),
    ] {
        let fixture = declared(
            "backup",
            Some("ours-s3cret"),
            &json!({ "hidden": true, "environment": "production" }),
        );
        run(
            &fixture,
            &["sync", "gitlab"],
            &[("SAFIX_CURL_STUB_DROPS", dropped)],
        )
        .expect_refusal(dropped)
        .says(said)
        .says("delete it there")
        .silent_about("ours-s3cret");
    }
    let fixture = declared("backup", None, &json!({}));
    fixture
        .run_with(&["set", "alice", "db-password"], "ours-s3cret\n")
        .expect_success("seeding safix's side");
    run(
        &fixture,
        &["sync", "gitlab"],
        &[("SAFIX_CURL_STUB_TRIMS", "1")],
    )
    .expect_refusal("a value stored without its line break")
    .says("did not return what was sent");
}

/// A token that may not read, a project it cannot see and a missing token are
/// each an error, and no variable is taken for an absent one.
#[test]
fn a_read_that_fails_is_never_absence() {
    let fixture = declared("backup", Some("ours-s3cret"), &json!({}));
    run(
        &fixture,
        &["sync", "gitlab"],
        &[("SAFIX_CURL_STUB_FORBIDS", "1")],
    )
    .expect_refusal("a token that may not manage variables")
    .says("1 not judged")
    .says("status 403")
    .says("403 Forbidden");
    run(
        &fixture,
        &["sync", "gitlab"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token GitLab refuses")
    .says("export GITLAB_TOKEN=")
    .silent_about(CURL_FIXTURE_TOKEN);
    std::fs::remove_file(fixture.curl_spool().join("held/projects%acme%shop")).unwrap();
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_refusal("a project the token cannot see")
        .says("1 not judged")
        .says("404 Project Not Found");
    assert!(!wrote(&fixture));
}

/// A create GitLab refuses for another reason than a taken key is reported by
/// its status and the parameter it names, without the answer that quotes the
/// value.
#[test]
fn a_refused_create_does_not_show_the_value() {
    let fixture = declared("backup", Some("ours-s3cret"), &json!({}));
    run(
        &fixture,
        &["sync", "gitlab"],
        &[("SAFIX_CURL_STUB_FAILS", "DB=400")],
    )
    .expect_refusal("a create GitLab refused")
    .says("status 400, about value")
    .silent_about("ours-s3cret");
    assert_eq!(fixture.curl_holds(PROJECT), json!({}));
}

/// The variables under the declared prefix that no mapping declares are named
/// from every page of the list, and a list that breaks off names none, since a
/// part of it would read as the whole.
#[test]
fn undeclared_variables_are_named_from_a_whole_listing_or_not_at_all() {
    let mut fixture = declared("backup", Some("ours-s3cret"), &json!({}));
    let mut held: serde_json::Map<String, Value> = (0..100)
        .map(|index| {
            let key = format!("AA{index:03}");
            (
                format!("{key}@*"),
                variable(&key, "*", "theirs-kept", &json!({})),
            )
        })
        .collect();
    held.insert(
        "DB@*".into(),
        variable("DB", "*", "ours-s3cret", &json!({})),
    );
    held.insert(
        "DB@staging".into(),
        variable("DB", "staging", "theirs-kept", &json!({})),
    );
    held.insert(
        "DB_URL@*".into(),
        variable("DB_URL", "*", "theirs-kept", &json!({})),
    );
    fixture.curl_seed(PROJECT, &Value::Object(held));
    fixture.store_settings_are(
        "gitlab",
        json!({ "address": "https://gitlab.example.com", "prefix": "DB" }),
    );

    run(&fixture, &["audit", "gitlab"], &[])
        .expect_success("an audit with undeclared variables")
        .says("projects/acme/shop#DB@staging")
        .says("projects/acme/shop#DB_URL@*")
        .silent_about("AA000")
        .silent_about("theirs-kept");
    run(
        &fixture,
        &["audit", "gitlab"],
        &[("SAFIX_CURL_STUB_BREAKS_AT", "2")],
    )
    .expect_success("an audit whose listing broke off")
    .silent_about("DB@staging");
    fixture.curl_seed(
        PROJECT,
        &json!({
            "DB@*": variable("DB", "*", "ours-s3cret", &json!({})),
            "DB_ONE@*": variable("DB_ONE", "*", "theirs-kept", &json!({})),
        }),
    );
    run(
        &fixture,
        &["audit", "gitlab"],
        &[("SAFIX_CURL_STUB_BREAKS_AT", "1")],
    )
    .expect_success("an audit without a listing")
    .silent_about("DB_ONE");
}

/// The modes that would replace GitLab's value, a pull of a hidden variable and
/// an instance reached in the clear are refused before curl runs.
#[test]
fn what_cannot_be_served_is_refused_before_curl_runs() {
    for mode in ["safix-to-gitlab", "two-way"] {
        let fixture = declared(mode, Some("ours-s3cret"), &json!({}));
        run(&fixture, &["sync", "gitlab"], &[])
            .expect_refusal(mode)
            .says("without a condition");
        assert_eq!(
            fixture.curl_recorded("argv"),
            Vec::<String>::new(),
            "{mode}"
        );
    }
    let mut fixture = declared("gitlab-to-safix", None, &json!({ "hidden": true }));
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_refusal("a pull of a hidden variable")
        .says("asks for a hidden variable");
    fixture.store_settings_are(
        "gitlab",
        json!({ "address": "http://gitlab.example.com", "prefix": null }),
    );
    run(&fixture, &["sync", "gitlab"], &[])
        .expect_refusal("an instance reached in the clear")
        .says("https://");
    assert_eq!(fixture.curl_recorded("argv"), Vec::<String>::new());
}
