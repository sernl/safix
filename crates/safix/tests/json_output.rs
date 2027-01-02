//! The reports `--json` writes, the refusal document, the `schema` verb,
//! `check --explain` and `rotate --due --dry-run`.
//!
//! Three claims run through every test below. Standard output under `--json`
//! is exactly one JSON document, which [`harness::Run::json`] asserts each time
//! it is called and copies into the corpus the schema check validates. The exit
//! status is the one the prose mode gives for the same invocation, asserted by
//! running both. And no document carries a value: the last test sets canaries on
//! both sides of a bridge and searches every stream of every form for them, for
//! their SHA-256 and for their base64.
//!
//! # The drills, and what each one broke
//!
//! Recorded in the change's task list as each was observed red.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;
#[path = "harness/issuer.rs"]
mod issuer;

use std::process::{Command, Stdio};

use harness::{ALICE_FILE, Fixture, Run};
use serde_json::{Value, json};

/// An hour, the shortest interval the declarations admit.
const HOUR: u64 = 3_600;

/// The password the modelled database is opened with.
const UNLOCK: &str = "fixture-database-password\n";

/// The machine and var the clan mapping names.
const MACHINE: &str = "meridian";
const VAR: &str = "ntfy/token";

fn finished(command: &mut Command) -> Run {
    let output = command
        .stdin(Stdio::null())
        .output()
        .expect("the command ran");
    Run {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// A run with nothing in its environment and nothing on its path: no
/// repository, no `nix`, no identity.
fn bare(fixture: &Fixture, arguments: &[&str]) -> Run {
    let mut command = harness::confined(harness::safix());
    command
        .args(arguments)
        .current_dir(fixture.work.join("tmp"))
        .env_clear()
        .env("PATH", "")
        .env("SAFIX_ERROR_FORMAT", "plain");
    finished(&mut command)
}

fn with(fixture: &Fixture, arguments: &[&str], extra: &[(String, String)]) -> Run {
    let borrowed: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_env(arguments, None, &borrowed)
}

/// The same invocation with and without `--json`: the document, and the two
/// runs' exit statuses asserted equal.
fn both(fixture: &Fixture, arguments: &[&str], extra: &[(String, String)]) -> (Value, Run) {
    let prose = with(fixture, arguments, extra);
    let mut flagged: Vec<&str> = arguments.to_vec();
    flagged.push("--json");
    let json = with(fixture, &flagged, extra);
    assert_eq!(
        json.code,
        prose.code,
        "--json moved the exit status\nprose:\n{}\njson:\n{}",
        prose.combined(),
        json.combined()
    );
    (json.json(), json)
}

fn codes(document: &Value) -> Vec<String> {
    document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["code"].as_str().unwrap().to_owned())
        .collect()
}

// ── refusals ───────────────────────────────────────────────────────────────

/// A refusal of a `--json` invocation is one refusal document on standard
/// output, standard error is what it is without the flag, and the exit status
/// is the refusal's own.
#[test]
fn a_refusal_under_json_is_one_refusal_document() {
    let fixture = Fixture::new();
    let prose = fixture.run(&["check", "nobody"]);
    let json = fixture.run(&["check", "--json", "nobody"]);
    assert_eq!(json.code, Some(1), "{}", json.combined());
    assert_eq!(json.code, prose.code);
    assert_eq!(json.stderr, prose.stderr, "--json changed standard error");
    assert!(prose.stdout.is_empty(), "the prose refusal wrote to stdout");
    let document = json.json();
    assert_eq!(document["schema"], "refusal/1");
    assert_eq!(document["code"], "safix::unknown_user");
    assert!(document["causes"].is_array());
}

/// A usage error on a `--json` command line is still a document.
#[test]
fn a_usage_error_under_json_is_a_refusal_document() {
    let fixture = Fixture::new();
    let prose = fixture.run(&["list", "alice", "bob"]);
    let json = fixture.run(&["list", "--json", "alice", "bob"]);
    assert_eq!(json.code, Some(1));
    assert_eq!(json.code, prose.code);
    assert_eq!(json.stderr, prose.stderr);
    assert_eq!(json.json()["code"], "safix::usage");
}

/// A verb that writes values defines no report, so `--json` is refused before
/// anything is decrypted.
#[test]
fn a_verb_without_a_report_refuses_json() {
    let fixture = Fixture::new();
    fixture
        .set("alice", "api-token", "CANARY-get-under-json")
        .expect_success("seeding a value");
    let run = fixture.run(&["get", "--json", "alice", "api-token"]);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.silent_about("CANARY-get-under-json");
    assert_eq!(run.json()["code"], "safix::usage");
}

/// A refusal's causes are carried with their own codes.
#[test]
fn a_cause_chain_carries_its_codes() {
    let mut fixture = Fixture::new();
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.declare_person("alice", &alice);
    fixture.declare_person("bob", &bob);
    fixture.seed_holder_of_nothing("alice");
    fixture.seed_holder_of_nothing("bob");
    let file = fixture.place_raw_age("alice", "deploy-key");
    let key = fixture.ssh_recipient();
    fixture.set_audience(&file, &["alice"], &[&key]);
    commit(&fixture, &file, b"not an age file\n");

    let run = fixture.run(&["check", "--json"]);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    let document = run.json();
    assert_eq!(document["code"], "safix::recipients_unreadable");
    let causes: Vec<&str> = document["causes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|cause| cause["code"].as_str())
        .collect();
    assert!(
        causes.contains(&"safix::age_header_unreadable"),
        "the cause is not named: {document}"
    );
}

// ── the schema verb ────────────────────────────────────────────────────────

/// The committed schemas, embedded at compile time so a run of one test in a
/// sandbox without the source tree still compares against the committed bytes.
/// The registry's own unit test holds the command's list to the directory.
const COMMITTED: &[(&str, &[u8])] = &[
    (
        "access-log-record",
        include_bytes!("../../../schema/access-log-record.schema.json"),
    ),
    ("audit", include_bytes!("../../../schema/audit.schema.json")),
    ("check", include_bytes!("../../../schema/check.schema.json")),
    (
        "declaration-file",
        include_bytes!("../../../schema/declaration-file.schema.json"),
    ),
    (
        "deploy",
        include_bytes!("../../../schema/deploy.schema.json"),
    ),
    (
        "deploy-status",
        include_bytes!("../../../schema/deploy-status.schema.json"),
    ),
    (
        "host-status",
        include_bytes!("../../../schema/host-status.schema.json"),
    ),
    ("list", include_bytes!("../../../schema/list.schema.json")),
    (
        "migrate-receipt",
        include_bytes!("../../../schema/migrate-receipt.schema.json"),
    ),
    (
        "migration-plan",
        include_bytes!("../../../schema/migration-plan.schema.json"),
    ),
    (
        "refusal",
        include_bytes!("../../../schema/refusal.schema.json"),
    ),
    (
        "rotate-deploy",
        include_bytes!("../../../schema/rotate-deploy.schema.json"),
    ),
    (
        "rotate-due",
        include_bytes!("../../../schema/rotate-due.schema.json"),
    ),
    (
        "rotate-retire",
        include_bytes!("../../../schema/rotate-retire.schema.json"),
    ),
    ("sync", include_bytes!("../../../schema/sync.schema.json")),
];

/// A committed schema prints byte for byte, with no repository, no `nix` and
/// no identity anywhere.
#[test]
fn schema_prints_a_committed_file_verbatim_without_a_repository() {
    let fixture = Fixture::new();
    for &(name, committed) in COMMITTED {
        let run = bare(&fixture, &["schema", name]);
        assert_eq!(run.code, Some(0), "{name}: {}", run.combined());
        assert_eq!(run.stdout, committed, "{name} is not printed verbatim");
    }
}

/// The listing names every committed schema, one per line.
#[test]
fn schema_lists_every_name() {
    let fixture = Fixture::new();
    let run = bare(&fixture, &["schema"]);
    assert_eq!(run.code, Some(0), "{}", run.combined());
    let output = run.output();
    let listed: Vec<&str> = output.lines().collect();
    let committed: Vec<&str> = COMMITTED.iter().map(|(name, _)| *name).collect();
    assert_eq!(listed, committed);
}

/// An unknown name is refused, naming the ones that exist.
#[test]
fn an_unknown_schema_is_refused_naming_the_known_ones() {
    let fixture = Fixture::new();
    let mut command = harness::confined(harness::safix());
    command
        .args(["schema", "nonesuch"])
        .current_dir(fixture.work.join("tmp"))
        .env_clear()
        .env("PATH", "");
    let run = finished(&mut command);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    assert_eq!(run.stdout, Vec::<u8>::new());
    run.says("safix::unknown_schema")
        .says("nonesuch")
        .says("check")
        .says("refusal");
}

// ── check ──────────────────────────────────────────────────────────────────

/// One file holding `api-token` alone, so every other name alice declares in it
/// is valueless, and `api-token` is past its deadline.
fn drifted() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.declare_rotation("hourly", HOUR);
    fixture.govern("alice", "api-token", "hourly", HOUR);
    fixture.stamp(
        "alice",
        "api-token",
        safix_core::stamps::now().saturating_sub(2 * HOUR),
    );
    fixture
}

/// Every finding carries its stable code and whether it fails; `ok` follows
/// the failing findings and the exit status is the prose mode's.
#[test]
fn check_json_reports_findings_with_codes_and_fails() {
    let fixture = drifted();
    let (document, run) = both(&fixture, &["check"], &[]);
    assert_eq!(run.code, Some(1));
    assert_eq!(document["schema"], "check/1");
    assert_eq!(document["ok"], false);
    assert_eq!(document["profile"], "default");
    assert_eq!(document["declaration"]["source"], "flake");
    let found = codes(&document);
    assert!(found.contains(&String::from("safix::check::valueless_name")));
    assert!(found.contains(&String::from("safix::check::rotation_due")));
    for finding in document["findings"].as_array().unwrap() {
        assert!(
            finding["code"]
                .as_str()
                .unwrap()
                .starts_with("safix::check::")
        );
        assert!(finding["fails"].is_boolean());
        assert!(finding["remedies"].is_array());
    }
    let due = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "safix::check::rotation_due")
        .unwrap();
    assert_eq!(due["name"], "api-token");
    assert_eq!(due["policy"], "hourly");
}

/// The flag's position among the verb's own arguments does not matter.
#[test]
fn check_json_flag_position_is_irrelevant() {
    let fixture = drifted();
    let before = fixture.run(&["check", "--json", "alice"]);
    let after = fixture.run(&["check", "alice", "--json"]);
    assert_eq!(before.code, after.code);
    let (mut first, mut second) = (before.json(), after.json());
    // The deadline is measured against the clock, which moved between runs.
    for document in [&mut first, &mut second] {
        for finding in document["findings"].as_array_mut().unwrap() {
            finding.as_object_mut().unwrap().remove("overdueSeconds");
        }
        for entry in document["entries"].as_array_mut().unwrap() {
            entry.as_object_mut().unwrap().remove("due");
        }
    }
    assert_eq!(first, second);
    assert_eq!(first["user"], "alice");
}

/// A run whose only finding is the tag-match note is `ok` and exits zero, as
/// the prose run does.
#[test]
fn check_json_notes_alone_are_ok() {
    let mut fixture = Fixture::new();
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.declare_person("alice", &alice);
    fixture.declare_person("bob", &bob);
    fixture.seed_holder_of_nothing("alice");
    fixture.seed_holder_of_nothing("bob");
    let file = fixture.place_raw_age("alice", "deploy-key");
    let key = fixture.ssh_recipient();
    fixture.set_audience(&file, &["alice"], &[&key]);
    commit(&fixture, &file, &encrypted(&[&key]));

    let (document, run) = both(&fixture, &["check"], &[]);
    assert_eq!(run.code, Some(0), "{}", run.combined());
    assert_eq!(document["ok"], true);
    assert_eq!(
        codes(&document),
        vec![String::from("safix::check::recipient_roster_tag_matched")]
    );
    assert_eq!(document["findings"][0]["fails"], false);
}

/// The account `--explain` prints names the entries the findings name, and the
/// JSON `entries` carry the same account.
#[test]
fn check_explain_matches_the_findings() {
    let fixture = drifted();
    let prose = fixture.run(&["check"]);
    let explained = fixture.run(&["check", "--explain"]);
    assert_eq!(explained.code, prose.code);
    assert!(
        explained
            .stderr
            .starts_with(prose.stderr.trim_end_matches(char::is_numeric)),
        "the findings differ between the two runs"
    );
    explained
        .says("What each entry resolved to")
        .says("alice mail-password: valueless; typed")
        .says("alice api-token: present; typed; due (hourly, deadline passed");

    let document = fixture.run(&["check", "--json"]).json();
    let mail = document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["user"] == "alice" && entry["name"] == "mail-password")
        .unwrap();
    assert_eq!(mail["value"], "valueless");
    assert_eq!(mail["required"], true);
    assert_eq!(mail["variable"], "MAIL_PASSWORD");
    let token = document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["user"] == "alice" && entry["name"] == "api-token")
        .unwrap();
    assert_eq!(token["value"], "present");
    assert_eq!(token["due"]["policy"], "hourly");
}

/// The account needs no identity: nothing on its path decrypts.
#[test]
fn check_explain_needs_no_identity() {
    let fixture = drifted();
    let run = fixture.run_env(
        &["check", "--explain"],
        None,
        &[("SOPS_AGE_KEY_FILE", "/dev/null")],
    );
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("alice api-token: present");
}

/// `--explain` with `--json` is refused: the document already carries it.
#[test]
fn check_explain_and_json_together_are_refused() {
    let fixture = drifted();
    let run = fixture.run(&["check", "--explain", "--json"]);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    assert_eq!(run.json()["code"], "safix::usage");
}

// ── a declaration file, a selected profile, and each entry's contract ──────

/// The declared default the contract carries; no document may.
const DECLARED_DEFAULT: &str = "CANARY-declared-default";

/// A repository declaring in `safix.toml`, the way
/// `tests/declaration_file.rs` builds one, whose `production` profile carries
/// a contract unlike the defaults: a description, an optional entry with a
/// default, a variable override, and a scope.
fn declared_in_toml() -> (Fixture, Vec<(String, String)>) {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ description = \"deploy token\", held_by = \"alice\" }}\n\
         LOG_LEVEL = {{ held_by = \"alice\", default = \"{DECLARED_DEFAULT}\" }}\n\
         api-key = {{ held_by = \"alice\", variable = \"SERVICE_API_KEY\" }}\n\
         \n\
         [profiles.production]\n\
         API_TOKEN = {{ description = \"production deploy token\" }}\n\
         \n\
         [scopes.deploy]\n\
         secrets = [\"API_TOKEN\"]\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
    // No program by this name exists, so a run that evaluated nix would fail.
    let no_nix = vec![(
        String::from("SAFIX_NIX"),
        String::from("/nonexistent/safix-test/nix"),
    )];
    with(&fixture, &["fix", "--yes"], &no_nix)
        .expect_success("fix writes the policy the declaration file implies");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    (fixture, no_nix)
}

#[test]
fn deploy_previews_only_addressed_ready_machines_without_ssh() {
    let (fixture, no_nix) = declared_in_toml();
    let path = fixture.repo.join("safix.toml");
    let mut declarations = std::fs::read_to_string(&path).unwrap();
    declarations.push_str(
        r#"
[machines.web]
deploy_to = "admin@web"
tags = ["edge"]
templates.welcome.content = "hello"

[machines.db]
deploy_to = "root@db"

[machines.spare]
pending = true
deploy_to = "root@spare"

[machines.local]
"#,
    );
    std::fs::write(&path, &declarations).unwrap();
    let (all, run) = both(&fixture, &["deploy", "--all", "--dry-run"], &no_nix);
    assert_eq!(run.code, Some(0), "{}", run.combined());
    assert_eq!(all["schema"], "deploy/1");
    assert_eq!(all["summary"]["planned"], 2);
    assert_eq!(all["summary"]["skipped"], 2);
    assert_eq!(all["machines"][0]["name"], "db");
    assert_eq!(all["machines"][1]["outputs"], json!(["/run/safix/welcome"]));
    assert_eq!(all["machines"][2]["reason"], "no deploy_to address");
    assert_eq!(all["machines"][3]["reason"], "pending");
    let (edge, _) = both(&fixture, &["deploy", "--tag", "edge", "--dry-run"], &no_nix);
    assert_eq!(edge["machines"][0]["address"], "admin@web");
    assert_eq!(edge["summary"]["planned"], 1);
    let (named, _) = both(&fixture, &["deploy", "web", "db", "--dry-run"], &no_nix);
    assert_eq!(named["machines"][0]["name"], "web");
    let (other, _) = both(
        &fixture,
        &["deploy", "web", "--to", "root@other", "--dry-run"],
        &no_nix,
    );
    assert_eq!(other["machines"][0]["address"], "root@other");
    for invalid in [
        &["web", "db", "--to", "other"][..],
        &["web", "local"],
        &["web", "web"],
        &["web", "--jobs", "0"],
        &["web", "--to", "admin@-bad"],
        &["--all", "web"],
        &["--tag", "unknown"],
    ] {
        let mut args = vec!["deploy", "--dry-run"];
        args.extend_from_slice(invalid);
        with(&fixture, &args, &no_nix).expect_refusal("invalid deployment selection");
    }
}

/// One entry of a document's `entries`, by name.
fn entry<'a>(document: &'a Value, name: &str) -> &'a Value {
    document["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("no entry {name} in {document}"))
}

/// The source, the selected profile and each entry's contract, asserted on
/// one document.
fn assert_contract(document: &Value) {
    assert_eq!(
        document["declaration"],
        json!({ "source": "declaration-file", "path": "safix.toml" })
    );
    assert_eq!(document["profile"], "production");

    let token = entry(document, "api_token--production");
    assert_eq!(token["required"], true);
    assert_eq!(token["description"], "production deploy token");
    assert_eq!(token["variable"], "API_TOKEN");
    assert_eq!(token["scopes"], json!(["deploy"]));

    let level = entry(document, "log_level--production");
    assert_eq!(level["required"], false);
    assert_eq!(level["description"], Value::Null);
    assert_eq!(level["variable"], "LOG_LEVEL");
    assert_eq!(level["scopes"], json!([]));

    let key = entry(document, "api-key--production");
    assert_eq!(key["variable"], "SERVICE_API_KEY");
    assert_eq!(key["required"], true);
}

/// `list --json` under a selected profile of a declaration file names the
/// file, the profile, and what the profile's contract declares for each
/// entry, and never the declared default.
#[test]
fn list_json_reports_the_declaration_file_profile_and_contract() {
    let (fixture, no_nix) = declared_in_toml();
    let (document, run) = both(
        &fixture,
        &["--profile", "production", "list", "alice"],
        &no_nix,
    );
    assert_eq!(run.code, Some(0), "{}", run.combined());
    assert_contract(&document);
    run.silent_about(DECLARED_DEFAULT);
}

/// `check --json` carries the same account, with the same exit status as the
/// prose run, and never the declared default.
#[test]
fn check_json_reports_the_declaration_file_profile_and_contract() {
    let (fixture, no_nix) = declared_in_toml();
    let (document, run) = both(&fixture, &["--profile", "production", "check"], &no_nix);
    assert_eq!(
        run.code,
        Some(1),
        "the unset token fails the run\n{}",
        run.combined()
    );
    assert_contract(&document);
    run.silent_about(DECLARED_DEFAULT);
    with(
        &fixture,
        &["--profile", "production", "check", "--explain"],
        &no_nix,
    )
    .says("alice api_token--production: valueless")
    .says("optional")
    .silent_about(DECLARED_DEFAULT);
}

// ── list ───────────────────────────────────────────────────────────────────

/// Every row of the table has an entry with the same cells.
#[test]
fn list_json_matches_the_table() {
    let fixture = drifted();
    let table = fixture.run(&["list", "alice"]).expect_success("listing");
    let (document, _) = both(&fixture, &["list", "alice"], &[]);
    assert_eq!(document["schema"], "list/1");
    assert_eq!(document["ok"], true);
    assert_eq!(document["user"], "alice");
    let entries = document["entries"].as_array().unwrap();
    let listed = table.output();
    let rows: Vec<&str> = listed.lines().skip(1).collect();
    assert_eq!(rows.len(), entries.len());
    for (row, entry) in rows.iter().zip(entries) {
        let cells: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(cells[0], entry["name"]);
        assert_eq!(cells[1], entry["origin"]);
        assert!(row.contains(entry["key"].as_str().unwrap()));
        assert!(row.contains(entry["file"].as_str().unwrap()));
    }
    let token = entries
        .iter()
        .find(|entry| entry["name"] == "api-token")
        .unwrap();
    assert_eq!(token["rotation"]["state"], "due");
    assert_eq!(token["rotation"]["policy"], "hourly");
    assert!(token["updated"].is_u64());
}

/// A person who holds nothing lists as an empty array.
#[test]
fn list_json_of_nobody_is_an_empty_array() {
    let mut fixture = Fixture::new();
    fixture.seed_holder_of_nothing("bob");
    let document = fixture
        .run(&["list", "--json", "bob"])
        .expect_success("listing")
        .json();
    assert_eq!(document["entries"], json!([]));
}

// ── audit and sync ─────────────────────────────────────────────────────────

fn clan_fixture(direction: &str) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_mapping(
        "ntfy-token",
        direction,
        (MACHINE, "ntfy", "token"),
        ("alice", "api-token"),
    );
    fixture
}

fn store_env(fixture: &Fixture) -> Vec<(String, String)> {
    let mut extra = fixture.store_env();
    extra.push((
        "SAFIX_CARD_STUB_DB_PASSWORD".to_owned(),
        UNLOCK.trim_end().to_owned(),
    ));
    extra
}

/// A diverged clan mapping fails; a lingering entry alone does not.
#[test]
fn audit_json_reports_divergence_and_lingering() {
    let fixture = clan_fixture("safix-to-clan");
    fixture
        .set("alice", "api-token", "CANARY-audit-safix")
        .expect_success("seeding the safix side");
    fixture.clan_seed(MACHINE, VAR, "CANARY-audit-clan");

    let (document, run) = both(&fixture, &["audit", "clan"], &fixture.clan_env());
    assert_eq!(run.code, Some(1));
    assert_eq!(document["schema"], "audit/1");
    assert_eq!(document["ok"], false);
    let clan = &document["targets"]["clan"];
    assert_eq!(clan["examined"], 1);
    assert_eq!(clan["mappings"][0]["mapping"], "ntfy-token");
    assert_eq!(clan["mappings"][0]["outcome"], "values");
    assert_eq!(clan["mappings"][0]["fails"], true);
    run.silent_about("CANARY-audit-safix")
        .silent_about("CANARY-audit-clan");

    let agreeing = clan_fixture("safix-to-clan");
    agreeing
        .set("alice", "api-token", "CANARY-in-step")
        .expect_success("seeding the safix side");
    agreeing.clan_seed(MACHINE, VAR, "CANARY-in-step");
    agreeing.clan_seed(MACHINE, "ntfy/other", "CANARY-lingering");
    let (document, run) = both(&agreeing, &["audit", "clan"], &agreeing.clan_env());
    assert_eq!(run.code, Some(0), "{}", run.combined());
    assert_eq!(document["ok"], true);
}

/// A diverged field is named, and neither side's contents appear.
#[test]
fn audit_json_names_diverged_fields_without_contents() {
    let mut fixture = Fixture::new();
    fixture.seed_output("password", ALICE_FILE);
    fixture.seed_sync_mapping(
        "grafana",
        "safix-to-keepassxc",
        ("alice", "password"),
        "alice/grafana",
        json!({"url": "https://CANARY-declared.example"}),
    );
    fixture
        .run_with(&["set", "alice", "password"], "CANARY-in-step")
        .expect_success("seeding the safix side");
    fixture.store_seed("safix/alice/grafana", "CANARY-in-step");
    fixture.store_seed_fields(
        "safix/alice/grafana",
        &[("url", "https://CANARY-the-person-typed.example")],
    );

    let extra = store_env(&fixture);
    let borrowed: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let prose = fixture.run_sync(&["audit", "keepassxc"], UNLOCK, &borrowed);
    let run = fixture.run_sync(&["audit", "keepassxc", "--json"], UNLOCK, &borrowed);
    assert_eq!(run.code, prose.code);
    assert_eq!(run.code, Some(1));
    let document = run.json();
    let mapping = &document["targets"]["keepassxc"]["mappings"][0];
    assert_eq!(mapping["outcome"], "fields_diverged");
    assert_eq!(mapping["fields"], json!(["url"]));
    run.silent_about("CANARY-declared")
        .silent_about("CANARY-the-person-typed")
        .silent_about("CANARY-in-step");
}

/// Each mapping a sync converged is listed with its outcome word, and a
/// conflict fails the run as it does in prose.
#[test]
fn sync_json_reports_each_mapping_and_its_outcome() {
    let mut fixture = Fixture::new();
    fixture.seed_output("one-way", ALICE_FILE);
    fixture.seed_output("both-ways", ALICE_FILE);
    fixture.seed_sync_mapping(
        "pushed",
        "safix-to-keepassxc",
        ("alice", "one-way"),
        "alice/pushed",
        json!({}),
    );
    fixture.seed_sync_mapping(
        "both",
        "two-way",
        ("alice", "both-ways"),
        "alice/both",
        json!({}),
    );
    let extra = store_env(&fixture);
    let borrowed: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture
        .run_with(&["set", "alice", "one-way"], "first")
        .expect_success("seeding one-way");
    fixture
        .run_with(&["set", "alice", "both-ways"], "agreed-value")
        .expect_success("seeding both-ways");
    fixture
        .run_sync(&["sync", "keepassxc"], UNLOCK, &borrowed)
        .expect_success("bootstrapping both mappings");

    fixture
        .run_with(&["set", "alice", "one-way"], "second")
        .expect_success("moving one-way");
    fixture
        .run_with(&["set", "alice", "both-ways"], "safix-moved")
        .expect_success("moving safix's side");
    fixture.store_seed("safix/alice/both", "the-database-moved-too");

    let run = fixture.run_sync(&["sync", "keepassxc", "--json"], UNLOCK, &borrowed);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    let document = run.json();
    assert_eq!(document["schema"], "sync/1");
    assert_eq!(document["ok"], false);
    let verdicts: Vec<(String, String, bool)> = document["targets"]["keepassxc"]["mappings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mapping| {
            (
                mapping["mapping"].as_str().unwrap().to_owned(),
                mapping["outcome"].as_str().unwrap().to_owned(),
                mapping["fails"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        verdicts,
        vec![
            (String::from("pushed"), String::from("updated"), false),
            (String::from("both"), String::from("conflict"), true),
        ]
    );
    run.silent_about("safix-moved")
        .silent_about("the-database-moved-too")
        .silent_about("second");
}

fn service_project(api: &issuer::Api) -> Fixture {
    use std::fmt::Write as _;
    let f = Fixture::new();
    let path = f.repo.join("safix.toml");
    let mut declaration = format!(
        r#"[project]
name = "delivery"
revision = "1.0"
[users.alice]
recipient = "{}"
"#,
        f.alice
    );
    for machine in ["web", "db", "worker"] {
        write!(
            declaration,
            "[machines.{machine}]\nrecipient = '{}'\ndeploy_to = 'root@{machine}'\n",
            f.new_recipient()
        )
        .unwrap();
    }
    declaration.push_str(
        "[profiles.default.TOKEN]\nheld_by = 'alice'\nshared_with = ['web', 'db', 'worker']\n",
    );
    std::fs::write(&path, &declaration).unwrap();
    let commit = || {
        f.git(&["add", "-A"]);
        f.git(&["commit", "-qm", "fixture"]);
    };
    commit();
    f.run(&["fix", "--yes"]).expect_success("policy");
    commit();
    f.run_env(&["set", "alice", "token"], Some("original"), &[])
        .expect_success("initial token");
    declaration.push_str(&issuer::http(
        &api.socket.local_addr().unwrap().to_string(),
        true,
        true,
    ));
    std::fs::write(path, declaration).unwrap();
    commit();
    f
}

fn observed_hosts(f: &Fixture, machine: &str, hash: &str) {
    let status = json!({
        "schema":"host-status/1", "ok":true, "machine":machine, "user":false,
        "interrupted":false, "installation":{
            "generation":hash, "bundle":hash, "installed_at":1, "published":1,
            "entries":{(hash):hash}, "evidence":{(hash):{"since":hash,"actions":[]}},
            "actions":[]
        }
    });
    std::fs::write(f.work.join(machine), status.to_string()).unwrap();
}

#[test]
fn retirement_keeps_all_three_consumer_groups_even_when_the_service_refuses() {
    use std::os::unix::fs::PermissionsExt;
    if !harness::envelope_or_skip() {
        return;
    }
    let mut api = issuer::Api::new(true);
    let f = service_project(&api);
    let file = f
        .git(&["ls-files"])
        .lines()
        .find(|name| name.ends_with("/secrets.yaml"))
        .unwrap()
        .to_owned();
    let hash = || digest(&std::fs::read_to_string(f.repo.join(&file)).unwrap());
    observed_hosts(&f, "db", &hash());
    api.serve(&f, f.command(issuer::ROTATE), None, true).unwrap();
    observed_hosts(&f, "web", &hash());
    let ssh = f.work.join("ssh");
    std::fs::write(
        &ssh,
        r#"#!/bin/sh
while [ "$#" -gt 2 ]; do shift; done
case "$1" in
    root@web|root@db) exec cat "$HOME/${1#root@}" ;;
    *) exit 255 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", f.work.display(), std::env::var("PATH").unwrap());
    for (success, outcome) in [(false, "refused"), (true, "retired")] {
        api.refuse_retirement = !success;
        let mut command = f.command(&["rotate", "--retire", "--yes", "--json", "alice", "token"]);
        command.env("PATH", &path);
        let run = api.serve(&f, command, None, success).unwrap();
        let report = run.json();
        assert_eq!(report["schema"], "rotate-retire/1");
        assert_eq!(report["ok"], success);
        let result = &report["result"];
        assert_eq!(result["outcome"], outcome);
        assert_eq!(result["current"], json!(["web"]));
        assert_eq!(result["stale"], json!(["db"]));
        assert_eq!(result["unchecked"], json!(["personal:alice", "worker"]));
        assert_eq!(result["refusal"].is_null(), success);
        assert_eq!(api.retirements, usize::from(success));
    }
}

// ── rotate --due --dry-run ─────────────────────────────────────────────────

/// `zz-root` mints a value; `aa-leaf` reads it. Both are due. Discovery walks
/// names in order and meets `aa-leaf` first; the plan puts `zz-root` first,
/// because it is declared first and `aa-leaf` reads it. `mail-password` is due
/// and typed.
fn overdue_chain() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["mail-password"]);
    fixture.seed_generator(
        "zz-root",
        ALICE_FILE,
        &[],
        &json!({
            "script": "printf root > \"$out/zz-root\"",
            "network": false, "runtimeInputs": ["coreutils"],
            "prompts": {}, "dependencies": [], "files": {},
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture.seed_generator(
        "aa-leaf",
        ALICE_FILE,
        &[],
        &json!({
            "script": "printf 'leaf-%s' \"$(cat \"$in/zz-root/zz-root\")\" > \"$out/aa-leaf\"",
            "network": false, "runtimeInputs": ["coreutils"],
            "prompts": {}, "dependencies": ["zz-root"], "files": {},
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture.declare_rotation("hourly", HOUR);
    let past = safix_core::stamps::now().saturating_sub(2 * HOUR);
    for name in ["zz-root", "aa-leaf", "mail-password"] {
        fixture.govern("alice", name, "hourly", HOUR);
        fixture.stamp("alice", name, past);
    }
    fixture
}

/// The listing's order is the order `rotate --due --yes` then commits in.
#[test]
fn a_dry_run_lists_the_order_a_rotation_takes() {
    if !harness::envelope_or_skip() {
        return;
    }
    let fixture = overdue_chain();
    let (document, run) = both(&fixture, &["rotate", "--due", "--dry-run"], &[]);
    assert_eq!(run.code, Some(0), "{}", run.combined());
    assert_eq!(document["schema"], "rotate-due/1");
    assert_eq!(
        document["runs"],
        json!([{ "user": "alice", "order": ["zz-root", "aa-leaf"] }])
    );
    assert_eq!(document["typed"][0]["name"], "mail-password");
    assert_eq!(
        document["typed"][0]["remedy"],
        "safix set alice mail-password"
    );

    let prose = fixture.run(&["rotate", "--due", "--dry-run"]);
    prose
        .says("safix generate --regenerate alice zz-root")
        .says("Nothing was minted, staged or committed.");

    let head = fixture.head();
    fixture
        .run(&["rotate", "--due", "--yes"])
        .expect_success("rotating what the dry run listed");
    let log = fixture.git(&["log", "--reverse", "--format=%s", &format!("{head}..HEAD")]);
    let generated: Vec<&str> = log
        .lines()
        .filter(|subject| subject.starts_with("chore(safix): generate "))
        .collect();
    assert_eq!(
        generated,
        vec![
            "chore(safix): generate zz-root for alice",
            "chore(safix): generate aa-leaf for alice",
        ],
        "the rotation ran another order than the dry run listed"
    );
}

/// A dry run writes nothing, commits nothing and stages nothing.
#[test]
fn a_dry_run_writes_nothing() {
    let fixture = overdue_chain();
    let head = fixture.head();
    let status = fixture.git(&["status", "--porcelain"]);
    for arguments in [
        &["rotate", "--due", "--dry-run"][..],
        &["rotate", "--due", "--dry-run", "--json"][..],
    ] {
        let run = fixture.run(arguments);
        assert_eq!(run.code, Some(0), "{}", run.combined());
    }
    assert_eq!(fixture.head(), head, "a dry run committed");
    assert_eq!(
        fixture.git(&["status", "--porcelain"]),
        status,
        "a dry run changed the tree"
    );
    let staged = std::fs::read_dir(fixture.staging_dir()).map_or(0, Iterator::count);
    assert_eq!(staged, 0, "a dry run left something in the staging root");
}

/// `--json` on a minting rotation is refused before anything is read, and the
/// flags only a minting run takes are refused on a dry one.
#[test]
fn rotate_json_without_dry_run_is_refused() {
    let fixture = overdue_chain();
    let head = fixture.head();
    for arguments in [
        &["rotate", "--due", "--json"][..],
        &["rotate", "--due", "--dry-run", "--yes"][..],
        &["rotate", "--due", "--dry-run", "--allow-disk-staging"][..],
    ] {
        let run = fixture.run(arguments);
        assert_eq!(run.code, Some(1), "{arguments:?}: {}", run.combined());
        run.says("usage: safix rotate");
    }
    assert_eq!(fixture.head(), head, "a refused rotation committed");
}

// ── no value in any report ─────────────────────────────────────────────────

fn digest(canary: &str) -> String {
    let output = run_with_input("sha256sum", &[], canary);
    output.split_whitespace().next().unwrap().to_owned()
}

fn base64(canary: &str) -> String {
    run_with_input("base64", &["-w0"], canary).trim().to_owned()
}

fn run_with_input(program: &str, arguments: &[&str], input: &str) -> String {
    let mut child = harness::confined(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input.as_bytes()).unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

/// No form, reporting or refusing, carries a canary from either side of a
/// bridge, its SHA-256, or its base64; nor does a two-way sync, which records
/// the SHA-256 of the value it converged on as its agreement.
#[test]
fn no_document_carries_a_value() {
    const SAFIX_SIDE: &str = "CANARY-value-free-safix";
    const CLAN_SIDE: &str = "CANARY-value-free-clan";
    const TWO_WAY_SIDE: &str = "CANARY-value-free-two-way";
    let mut fixture = clan_fixture("safix-to-clan");
    fixture
        .set("alice", "api-token", SAFIX_SIDE)
        .expect_success("seeding the safix side");
    fixture.clan_seed(MACHINE, VAR, CLAN_SIDE);
    fixture.declare_rotation("hourly", HOUR);
    fixture.govern("alice", "api-token", "hourly", HOUR);
    fixture.stamp(
        "alice",
        "api-token",
        safix_core::stamps::now().saturating_sub(2 * HOUR),
    );

    let forbidden: Vec<String> = [SAFIX_SIDE, CLAN_SIDE]
        .iter()
        .flat_map(|canary| [(*canary).to_owned(), digest(canary), base64(canary)])
        .collect();
    let environment = fixture.clan_env();
    let forms: [&[&str]; 8] = [
        &["check", "--json"],
        &["check", "--explain"],
        &["list", "--json", "alice"],
        &["audit", "clan", "--json"],
        &["rotate", "--due", "--dry-run"],
        &["rotate", "--due", "--dry-run", "--json"],
        &["get", "--json", "alice", "api-token"],
        &["sync", "clan", "--json"],
    ];
    for arguments in forms {
        let run = with(&fixture, arguments, &environment);
        for needle in &forbidden {
            assert!(
                !run.combined().contains(needle.as_str()),
                "{arguments:?} carries {needle:?}\n{}",
                run.combined()
            );
        }
        if arguments.contains(&"--json") {
            let _ = run.json();
        }
    }

    fixture.seed_output("both-ways", ALICE_FILE);
    fixture.seed_sync_mapping(
        "both",
        "two-way",
        ("alice", "both-ways"),
        "alice/both",
        json!({}),
    );
    fixture
        .run_with(&["set", "alice", "both-ways"], TWO_WAY_SIDE)
        .expect_success("seeding the two-way side");
    let extra = store_env(&fixture);
    let borrowed: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let run = fixture.run_sync(&["sync", "keepassxc", "--json"], UNLOCK, &borrowed);
    for needle in [
        TWO_WAY_SIDE.to_owned(),
        digest(TWO_WAY_SIDE),
        base64(TWO_WAY_SIDE),
    ] {
        assert!(
            !run.combined().contains(needle.as_str()),
            "a two-way sync carries {needle:?}\n{}",
            run.combined()
        );
    }
    assert_eq!(run.code, Some(0), "{}", run.combined());
    let mapping = &run.json()["targets"]["keepassxc"]["mappings"][0];
    assert_eq!(mapping["mapping"], "both");
    assert_eq!(mapping["outcome"], "updated");
}

/// The bytes `age` writes for a fixed value to these recipients.
fn encrypted(recipients: &[&str]) -> Vec<u8> {
    let mut age = harness::confined("age");
    age.arg("--encrypt");
    for recipient in recipients {
        age.args(["-r", recipient]);
    }
    let mut child = age
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"CANARY-raw-age\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "age refused to encrypt");
    output.stdout
}

/// Put these bytes at a file and commit them.
fn commit(fixture: &Fixture, file: &str, bytes: &[u8]) {
    let path = fixture.repo.join(file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-qm", "fixture: raw age ciphertext"]);
}
