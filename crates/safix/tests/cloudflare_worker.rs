//! `safix sync` and `safix audit` with a Cloudflare Worker's own secrets,
//! driven against a modelled curl and API and the real everything else.
//!
//! The curl is `tests/support/curl-stub.rs`, whose header says where its
//! answers come from. It ends any run that asks for a deployment, a deletion or
//! the secrets endpoint, or that carries the value anywhere but in a request
//! body, so every claim here that nothing else was touched rests on that.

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

const ACCOUNT: &str = "985e105f4ecef8ad9ca31a8372d0c353";
const HOLDER: &str = "worker/985e105f4ecef8ad9ca31a8372d0c353/web";

fn id(number: u64) -> String {
    format!("00000000-0000-4000-8000-{number:012}")
}

fn version(number: u64, env: &Value) -> Value {
    json!({ "id": id(number), "number": number, "env": env })
}

/// Versions 6 and 7 of the Worker `web`, the later deployed alone.
fn settled() -> Value {
    json!({
        "deployed": [{ "version_id": id(7), "percentage": 100 }],
        "versions": [
            version(6, &json!({})),
            version(7, &json!({ "OLD": { "type": "secret_text" }, "KV": { "type": "kv_namespace" } })),
        ],
    })
}

fn map(fixture: &mut Fixture, id: &str, entry: &str, mode: &str, name: &str) {
    fixture.seed_output(entry, ALICE_FILE);
    fixture.seed_store_mapping(
        "cloudflare-worker",
        id,
        mode,
        ("alice", entry),
        &json!({ "account": ACCOUNT, "worker": "web", "name": name }),
        &json!({}),
    );
}

/// alice's `db-password`, set to `value`, mapped to `DB` with `mode`, over a
/// Worker in the state `worker`.
fn declared(mode: &str, value: &str, worker: &Value) -> Fixture {
    let mut fixture = Fixture::new();
    map(&mut fixture, "db", "db-password", mode, "DB");
    fixture
        .run_with(&["set", "alice", "db-password"], value)
        .expect_success("seeding safix's side");
    fixture.curl_seed(HOLDER, worker);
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

fn patches(fixture: &Fixture) -> usize {
    fixture
        .curl_recorded("requests")
        .iter()
        .filter(|request| request.starts_with("PATCH"))
        .count()
}

/// A refused run that sent no patch and left the Worker as it was.
fn untouched(fixture: &Fixture, worker: &Value) {
    assert_eq!(patches(fixture), 0);
    assert_eq!(&fixture.curl_holds(HOLDER), worker);
}

/// `backup` makes one version out of the deployed one, with the value byte for
/// byte, deploys nothing, and says which version and how to deploy it.
#[test]
fn a_backup_stages_an_absent_secret_in_a_new_version_and_deploys_nothing() {
    let value = "s3\"cr\\et {{CLOUDFLARE_API_TOKEN}}\n";
    let fixture = declared("backup", value, &settled());

    run(&fixture, &["sync", "cloudflare-worker"], &[])
        .expect_success("staging a secret")
        .says(&format!("staged in version {}", id(8)))
        .says(&format!(
            "wrangler versions deploy {}@100 --name web",
            id(8)
        ))
        .silent_about(CURL_FIXTURE_TOKEN);

    let after = fixture.curl_holds(HOLDER);
    assert_eq!(after["deployed"], settled()["deployed"]);
    assert_eq!(after["versions"].as_array().unwrap().len(), 3);
    assert_eq!(after["versions"][1], settled()["versions"][1]);
    assert_eq!(
        after["versions"][2]["env"],
        json!({
            "OLD": { "type": "secret_text" },
            "KV": { "type": "kv_namespace" },
            "DB": { "type": "secret_text", "text": value },
        })
    );
    let worker = format!("/accounts/{ACCOUNT}/workers");
    let deployments = format!("GET {worker}/scripts/web/deployments");
    let versions = format!("{worker}/workers/web/versions");
    assert_eq!(
        fixture.curl_recorded("requests"),
        [
            deployments.clone(),
            format!("GET {versions}/latest"),
            deployments.clone(),
            format!("GET {versions}/latest"),
            format!("PATCH {versions}/latest"),
            format!("GET {versions}/{}", id(8)),
            format!("GET {versions}?per_page=100&page=1"),
            deployments,
        ]
    );
}

/// The report's document carries the version and the command, and the outcome
/// stays the word every target uses for a written value.
#[test]
fn the_document_names_the_version_and_the_command() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    let ran = run(&fixture, &["sync", "cloudflare-worker", "--json"], &[]);
    let mapping = &ran.json()["targets"]["cloudflare-worker"]["mappings"][0];
    assert_eq!(mapping["outcome"], "updated");
    assert_eq!(
        mapping["staged"],
        json!({
            "version": id(8),
            "number": 8,
            "deploy": format!("wrangler versions deploy {}@100 --name web", id(8)),
        })
    );
}

/// Two secrets of one Worker in one run are two versions, the second built on
/// the first, and both reports give the one command that deploys both.
#[test]
fn two_secrets_of_one_run_are_a_chain_whose_last_version_holds_both() {
    let mut fixture = declared("backup", "ours-s3cret", &settled());
    map(&mut fixture, "mail", "mail-password", "backup", "MAIL");
    fixture
        .run_with(&["set", "alice", "mail-password"], "another-value")
        .expect_success("seeding the second entry");

    let ran = run(&fixture, &["sync", "cloudflare-worker"], &[]);
    let ran = ran
        .expect_success("staging two secrets")
        .says(&format!("staged in version {}", id(8)))
        .says(&format!("staged in version {}", id(9)))
        .silent_about(&format!("deploy {}@100", id(8)));
    assert_eq!(
        ran.combined()
            .matches(&format!("wrangler versions deploy {}@100", id(9)))
            .count(),
        2
    );

    let last = &fixture.curl_holds(HOLDER)["versions"][3];
    assert_eq!(last["env"]["DB"]["text"], "ours-s3cret");
    assert_eq!(last["env"]["MAIL"]["text"], "another-value");
    assert_eq!(fixture.curl_recorded("lists").len(), 1);
}

/// A version another writer makes between the read and the patch is found by
/// the numbers, and the version safix made is named as one not to deploy.
#[test]
fn a_version_that_came_in_between_is_a_conflict_and_nothing_follows_it() {
    let mut fixture = declared("backup", "ours-s3cret", &settled());
    map(&mut fixture, "mail", "mail-password", "backup", "MAIL");
    fixture
        .run_with(&["set", "alice", "mail-password"], "another-value")
        .expect_success("seeding the second entry");

    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_RACES", "1")],
    )
    .expect_refusal("a patch that landed on another writer's version")
    .says(&format!("do not deploy version {}", id(9)))
    .says("another version came in between")
    .says("nothing was sent for this mapping")
    .silent_about("wrangler versions deploy");

    assert_eq!(patches(&fixture), 1);
    assert_eq!(
        fixture.curl_holds(HOLDER)["deployed"],
        settled()["deployed"]
    );
}

/// A patch that dropped the Worker's other bindings, which would mean that
/// Cloudflare does not merge as documented, is a conflict.
#[test]
fn a_version_without_the_bases_bindings_is_a_conflict() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_REPLACES", "1")],
    )
    .expect_refusal("a patch that replaced the bindings")
    .says(&format!("do not deploy version {}", id(8)))
    .says("other bindings are not the ones");
}

/// A deployment made while safix was staging is a conflict: deploying the
/// staged version would undo it.
#[test]
fn a_deployment_made_during_the_run_is_a_conflict() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_REDEPLOYS", "1")],
    )
    .expect_refusal("a deployment during the run")
    .says(&format!("do not deploy version {}", id(8)))
    .says("no longer the only one deployed");
}

/// A plain-text variable of the same name is refused as what it is.
#[test]
fn a_binding_of_another_kind_with_the_name_is_refused() {
    let mut worker = settled();
    worker["versions"][1]["env"]["DB"] = json!({ "type": "plain_text", "text": "visible" });
    let fixture = declared("backup", "ours-s3cret", &worker);
    run(&fixture, &["sync", "cloudflare-worker"], &[])
        .expect_refusal("a secret over a plain-text variable")
        .says("of type plain_text");
    untouched(&fixture, &worker);
}

/// A name the deployed version holds is refused, with the command that
/// replaces it without deploying.
#[test]
fn a_secret_the_deployed_version_holds_is_refused() {
    let mut worker = settled();
    worker["versions"][1]["env"]["DB"] = json!({ "type": "secret_text" });
    let fixture = declared("backup", "ours-s3cret", &worker);
    run(&fixture, &["sync", "cloudflare-worker"], &[])
        .expect_refusal("a secret that is deployed")
        .says("exists in the Worker's deployed version")
        .says("wrangler versions secret put DB --name web");
    untouched(&fixture, &worker);
}

/// Neither a gradual deployment nor a latest version nobody deployed is built
/// on: the staged version would carry it into service.
#[test]
fn a_worker_whose_latest_version_is_not_deployed_alone_is_refused() {
    let mut gradual = settled();
    gradual["deployed"] = json!([
        { "version_id": id(6), "percentage": 90 },
        { "version_id": id(7), "percentage": 10 },
    ]);
    let mut behind = settled();
    behind["deployed"] = json!([{ "version_id": id(6), "percentage": 100 }]);
    let mut never = settled();
    never["deployed"] = json!([]);
    for (worker, deployed) in [
        (gradual, format!("{} at 90%", id(6))),
        (behind, format!("{} at 100%", id(6))),
        (never, "nothing".to_owned()),
    ] {
        let fixture = declared("backup", "ours-s3cret", &worker);
        run(&fixture, &["sync", "cloudflare-worker"], &[])
            .expect_refusal("a Worker with a rollout under way")
            .says("not the only one deployed")
            .says(&deployed)
            .says(&format!(
                "wrangler versions deploy {}@100 --name web",
                id(7)
            ));
        untouched(&fixture, &worker);
    }
}

/// A list of versions that does not show the new one yet is waited for, and
/// one that cannot be read leaves the stage unknown rather than done.
#[test]
fn a_list_that_lags_is_waited_for_and_one_that_fails_is_unknown() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_LAGS", "2")],
    )
    .expect_success("a list two reads behind")
    .says("waiting for Cloudflare's list of the versions of web");
    assert_eq!(fixture.curl_recorded("lists").len(), 3);

    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_LIST_FAILS", "1")],
    )
    .expect_refusal("a list that cannot be read")
    .says("cannot say whether")
    .says(&format!("it made version {}", id(8)))
    .silent_about("wrangler versions deploy");
}

/// A token that may read and not write is refused as one, and the Worker is as
/// it was.
#[test]
fn a_token_that_may_not_write_is_refused_naming_the_permission() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_FORBIDS_WRITES", "1")],
    )
    .expect_refusal("a token without the permission")
    .says("Workers Scripts Edit")
    .silent_about(CURL_FIXTURE_TOKEN);
    assert_eq!(fixture.curl_holds(HOLDER), settled());

    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["audit", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_REFUSES_TOKEN", "1")],
    )
    .expect_refusal("a token that may not read")
    .says("Workers Scripts Edit")
    .silent_about("diverged");
}

/// An answer lost after the patch was sent is an unknown, and the audit that
/// follows finds the secret staged.
#[test]
fn an_answer_that_is_lost_is_unknown_and_an_audit_finds_the_version() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_LOSES_ANSWER", "1")],
    )
    .expect_refusal("an answer that never came")
    .says("cannot say whether")
    .says("no answer came")
    .says("may have been made");
    assert_eq!(patches(&fixture), 1);

    run(&fixture, &["audit", "cloudflare-worker"], &[])
        .expect_refusal("an audit of a staged secret")
        .says(&format!("is staged in version {}", id(8)));
    run(&fixture, &["sync", "cloudflare-worker"], &[])
        .expect_refusal("a sync of a staged secret")
        .says("in no deployed version");
    assert_eq!(patches(&fixture), 1);
}

/// A patch Cloudflare refuses is reported by status and code, without the
/// answer that quotes the value.
#[test]
fn a_refused_patch_is_reported_without_its_answer() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    run(
        &fixture,
        &["sync", "cloudflare-worker"],
        &[("SAFIX_CURL_STUB_FAILS", "DB=400")],
    )
    .expect_refusal("a patch Cloudflare refused")
    .says("status 400")
    .says("10021")
    .silent_about("ours-s3cret");
    assert_eq!(fixture.curl_holds(HOLDER), settled());
}

/// `audit` tells a name in the deployed version, one only in a staged version
/// and one in neither apart, by the code in its document.
#[test]
fn an_audit_says_whether_a_name_is_deployed_staged_or_nowhere() {
    let finding = |worker: &Value| {
        let fixture = declared("backup", "ours-s3cret", worker);
        let ran = run(&fixture, &["audit", "cloudflare-worker", "--json"], &[]);
        untouched(&fixture, worker);
        let target = ran.json()["targets"]["cloudflare-worker"].clone();
        (
            target["mappings"][0]["outcome"].clone(),
            target["mappings"][0]["refusal"]["code"].clone(),
            target["lingering"].clone(),
        )
    };
    let old = json!([format!("{ACCOUNT}/web/OLD")]);
    let secret = json!({ "type": "secret_text" });

    assert_eq!(
        finding(&settled()),
        (json!("diverged"), Value::Null, old.clone())
    );

    let mut staged = settled();
    let versions = staged["versions"].as_array_mut().unwrap();
    versions.push(version(8, &json!({ "OLD": secret, "DB": secret })));
    assert_eq!(
        finding(&staged),
        (
            json!("unjudgeable"),
            json!("safix::worker_secret_staged"),
            old.clone()
        )
    );

    staged["deployed"] = json!([{ "version_id": id(8), "percentage": 100 }]);
    assert_eq!(
        finding(&staged),
        (
            json!("unjudgeable"),
            json!("safix::secret_store_name_exists"),
            old
        )
    );
}

/// A Worker Cloudflare does not know is unjudged and never read as one
/// without the secret.
#[test]
fn a_worker_that_cannot_be_read_is_not_judged() {
    let fixture = declared("backup", "ours-s3cret", &settled());
    std::fs::remove_dir_all(fixture.curl_spool().join("held")).unwrap();
    run(&fixture, &["sync", "cloudflare-worker"], &[])
        .expect_refusal("a Worker that does not exist")
        .says("1 not judged")
        .says("code 10007");
    assert_eq!(patches(&fixture), 0);
}

/// Every mode that would replace or pull a value is refused before curl runs.
#[test]
fn every_mode_but_backup_is_refused_before_curl_runs() {
    for mode in [
        "safix-to-cloudflare-worker",
        "cloudflare-worker-to-safix",
        "two-way",
    ] {
        let fixture = declared(mode, "ours-s3cret", &settled());
        run(&fixture, &["sync", "cloudflare-worker"], &[])
            .expect_refusal(mode)
            .says("cannot honour")
            .says("never returns a stored value");
        assert!(fixture.curl_recorded("argv").is_empty(), "{mode}");
    }
}
