//! `fallback`: what `safix run`, `safix env` and `safix get` read from a mapped
//! store when safix holds no value, and every answer that is not a value.
//!
//! The declarations are a `safix.toml`, so no nix is run. The stores are the
//! stand-ins under `tests/support/`, and every run is given all of them, so what
//! a stand-in recorded is the whole of what safix asked that store.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Run, borrowed, store_stub};
use serde_json::{Value, json};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// `API_TOKEN` over `OpenBao` and then 1Password, with a pull from each.
const TWO_STORES: &str = "\
[profiles.default]
API_TOKEN = { fallback = [\"openbao\", \"1password\"] }
";

/// The mappings [`TWO_STORES`] and its variants are read through.
const TOKEN_MAPPINGS: &str = "
[openbao]
mount = \"secret\"

[openbao.mappings.token]
mode = \"openbao-to-safix\"
safix = { user = \"alice\", name = \"api_token\" }
openbao = { name = \"apps/api\", key = \"token\" }

[onepassword.mappings.token]
mode = \"1password-to-safix\"
safix = { user = \"alice\", name = \"api_token\" }
onepassword = { vault = \"Team\", item = \"api\" }
";

/// A repository declaring alice and `body`, with its policy committed;
/// `PASS_STORE` in it is the fixture's own pass store.
fn declared(body: &str) -> Fixture {
    let fixture = Fixture::new();
    let text = format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
         [users.alice]\nrecipient = \"{}\"\n\n{body}",
        fixture.alice
    )
    .replace("PASS_STORE", &fixture.pass_store().to_string_lossy());
    std::fs::write(fixture.repo.join("safix.toml"), text).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], &[]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    fixture
}

/// [`TWO_STORES`] with its mappings.
fn two_stores() -> Fixture {
    declared(&format!("{TWO_STORES}{TOKEN_MAPPINGS}"))
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

/// Where the setec and kubectl stand-ins keep their records.
fn spool(fixture: &Fixture) -> std::path::PathBuf {
    fixture.work.join("stub-spool")
}

/// Every stand-in a declaration here can reach, whichever the run declares.
fn stores(fixture: &Fixture) -> Vec<(String, String)> {
    let mut environment = fixture.openbao_env();
    environment.extend(fixture.onepassword_env());
    environment.extend(fixture.pass_env());
    environment.extend(fixture.aws_env());
    environment.extend(fixture.hashicorp_vault_env());
    environment.extend(fixture.cloud_env("AZ"));
    environment.extend(fixture.cloud_env("GCLOUD"));
    environment.extend([
        ("SAFIX_SETEC".to_owned(), store_stub("safix-setec-stub")),
        ("SAFIX_KUBECTL".to_owned(), store_stub("safix-kubectl-stub")),
        (
            "SAFIX_STORE_STUB_SPOOL".to_owned(),
            spool(fixture).to_string_lossy().into_owned(),
        ),
    ]);
    environment
}

fn run(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let stores = stores(fixture);
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&stores));
    environment.extend_from_slice(switches);
    fixture.run_env(arguments, None, &environment)
}

/// A run whose refusal carries its code.
fn refused(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let stores = stores(fixture);
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&stores));
    environment.extend_from_slice(switches);
    fixture
        .run_graphical_env(arguments, &environment)
        .expect_refusal("a refused read")
}

/// Print one variable of a run over `selection`.
fn printed<'a>(selection: &[&'a str], script: &'a str) -> Vec<&'a str> {
    let mut words = vec!["run"];
    words.extend_from_slice(selection);
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        words.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    words.extend_from_slice(&["--", "sh", "-c", script]);
    words
}

fn stdout(run: &Run) -> String {
    String::from_utf8(run.stdout.clone()).unwrap()
}

/// A login item whose password is `value`.
fn login(value: &str) -> Value {
    json!({
        "id": "api", "title": "api", "category": "LOGIN",
        "fields": [{
            "id": "password", "type": "CONCEALED", "purpose": "PASSWORD",
            "label": "password", "value": value,
        }],
    })
}

/// What the access log recorded, each record copied into the schema corpus.
fn records(fixture: &Fixture, label: &str) -> Vec<Value> {
    let log = fixture.work.join(".local/state/safix/access.jsonl");
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .enumerate()
        .map(|(number, line)| {
            if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
                let directory = std::path::PathBuf::from(root).join("access-log-record");
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(directory.join(format!("{label}-{number}.json")), line).unwrap();
            }
            serde_json::from_str(line).unwrap()
        })
        .collect()
}

fn no_store_was_asked(fixture: &Fixture) {
    assert!(fixture.bao_recorded("argv").is_empty(), "bao was started");
    assert!(
        fixture.onepassword_recorded("argv").is_empty(),
        "op was started"
    );
    assert!(fixture.pass_recorded("argv").is_empty(), "pass was started");
    assert!(fixture.aws_recorded("argv").is_empty(), "aws was started");
    for tool in ["AZ", "GCLOUD"] {
        assert!(
            fixture.cloud_recorded(tool, "argv").is_empty(),
            "{tool} was started"
        );
    }
    assert!(
        !spool(fixture).join("argv").exists(),
        "setec or kubectl was started"
    );
}

/// The repository as the run found it: nothing written, nothing committed.
fn unchanged(fixture: &Fixture, head: &str) {
    assert_eq!(fixture.status(), "", "the run wrote into the repository");
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
}

fn head(fixture: &Fixture) -> String {
    fixture.git(&["rev-parse", "HEAD"])
}

#[test]
fn a_stored_value_wins_and_starts_no_store() {
    let fixture = two_stores();
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    fixture
        .run_env(
            &["set", "alice", "api_token"],
            Some("from-safix"),
            &[NO_NIX],
        )
        .expect_success("set");
    let ran = run(
        &fixture,
        &printed(&["--all"], "printf %s \"$API_TOKEN\""),
        &[],
    )
    .expect_success("run");
    assert_eq!(stdout(&ran), "from-safix");
    ran.silent_about("openbao");
    let got = run(&fixture, &["get", "api_token"], &[]).expect_success("get");
    assert_eq!(stdout(&got), "from-safix");
    no_store_was_asked(&fixture);
    let logged = records(&fixture, "fallback-stored");
    assert!(logged.iter().all(|record| record.get("fallback").is_none()));
}

#[test]
fn the_next_store_answers_when_the_first_holds_no_such_item() {
    let fixture = two_stores();
    fixture.onepassword_seed_item("Team", "api", &login("from-op"));
    let before = head(&fixture);
    let ran = run(
        &fixture,
        &printed(&["--all"], "printf %s \"$API_TOKEN\""),
        &[],
    )
    .expect_success("run");
    assert_eq!(stdout(&ran), "from-op");
    ran.says("api_token holds no value in safix, and openbao holds no item at apps/api#token");
    ran.says("api_token holds no value in safix; read from 1password at Team/api");
    assert!(!ran.stderr.contains("from-op"), "{}", ran.stderr);
    unchanged(&fixture, &before);
    assert_eq!(fixture.bao_recorded("writes"), Vec::<String>::new());

    let env = run(&fixture, &["env", "--all", "--format", "json"], &[]).expect_success("env");
    let printed: Value = serde_json::from_str(&stdout(&env)).unwrap();
    assert_eq!(printed["API_TOKEN"], "from-op");
    let got = run(&fixture, &["get", "api_token"], &[]).expect_success("get");
    assert_eq!(stdout(&got), "from-op");

    let logged = records(&fixture, "fallback-answered");
    assert_eq!(logged.len(), 3, "one record for each of run, env and get");
    for record in &logged {
        assert_eq!(record["fallback"], json!({ "api_token": "1password" }));
    }
    let table = run(&fixture, &["log"], &[]).expect_success("log");
    assert!(
        stdout(&table).contains("api_token from 1password"),
        "{}",
        stdout(&table)
    );
}

/// One session check per store, whichever number of entries reach it.
#[test]
fn two_entries_of_one_store_open_it_once() {
    let fixture = declared(
        "[profiles.default]\n\
         A = { fallback = [\"openbao\"] }\nB = { fallback = [\"openbao\"] }\n\n\
         [openbao]\nmount = \"secret\"\n\
         [openbao.mappings.a]\nmode = \"openbao-to-safix\"\n\
         safix = { user = \"alice\", name = \"a\" }\nopenbao = { name = \"apps/a\", key = \"v\" }\n\
         [openbao.mappings.b]\nmode = \"two-way\"\n\
         safix = { user = \"alice\", name = \"b\" }\nopenbao = { name = \"apps/b\", key = \"v\" }\n",
    );
    fixture.bao_seed("apps/a", 1, &json!({ "v": "value-a" }));
    fixture.bao_seed("apps/b", 1, &json!({ "v": "value-b\n" }));
    let ran = run(
        &fixture,
        &printed(&["--all"], "printf '%s|%s|' \"$A\" \"$B\""),
        &[],
    )
    .expect_success("run");
    assert_eq!(
        stdout(&ran),
        "value-a|value-b\n|",
        "a value is delivered as the store holds it, its trailing newline with it"
    );
    let argv = fixture.bao_recorded("argv");
    let sessions = argv
        .iter()
        .filter(|vector| vector.starts_with("token lookup"))
        .count();
    assert_eq!(sessions, 1, "{argv:?}");
    // B's mapping is two-way, and its memory of the last agreement is neither
    // read nor written.
    assert_eq!(fixture.bao_recorded("writes"), Vec::<String>::new());
    assert!(
        !argv.iter().any(|vector| vector.contains("sync-state")),
        "{argv:?}"
    );
}

#[test]
fn an_item_no_store_holds_is_missing_and_names_every_store_asked() {
    let fixture = two_stores();
    for arguments in [
        printed(&["--all"], "true"),
        vec!["env", "--all", "--format", "json"],
        vec!["get", "api_token"],
    ] {
        let missing = refused(&fixture, &arguments, &[]);
        assert_eq!(missing.refusal_code(), "value_missing", "{arguments:?}");
        missing.says("api_token: openbao at apps/api#token, 1password at Team/api");
        missing.says("safix set");
    }
}

/// Each answer that is neither a value nor "no such item" ends the run with
/// that store's own refusal, and the store after it is never started.
#[test]
fn a_store_that_cannot_answer_ends_the_run() {
    for (switch, code) in [
        (
            ("SAFIX_BAO_STUB_SIGNED_OUT", "1"),
            "secret_store_signed_out",
        ),
        (("SAFIX_BAO_STUB_SEALED", "1"), "secret_store"),
        (("SAFIX_BAO_STUB_REFUSES", "apps/api"), "secret_store"),
    ] {
        let fixture = two_stores();
        fixture.onepassword_seed_item("Team", "api", &login("from-op"));
        for arguments in [
            printed(&["--all"], "echo started"),
            vec!["get", "api_token"],
        ] {
            let ended = refused(&fixture, &arguments, &[switch]);
            assert!(
                ended.refusal_code().starts_with(code),
                "{switch:?}: {}",
                ended.refusal_code()
            );
            ended.says("api_token holds no value in safix, and openbao did not say");
            assert!(!stdout(&ended).contains("started"));
        }
        assert!(
            fixture.onepassword_recorded("argv").is_empty(),
            "{switch:?}: the store after a refusal was started"
        );
        assert!(
            records(&fixture, "fallback-refused").is_empty(),
            "{switch:?}: nothing was revealed and an access was recorded"
        );
    }
}

#[test]
fn an_ambiguous_item_ends_the_run() {
    let fixture = declared(&format!(
        "[profiles.default]\nAPI_TOKEN = {{ fallback = [\"1password\", \"openbao\"] }}\n{TOKEN_MAPPINGS}"
    ));
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let ended = refused(
        &fixture,
        &["get", "api_token"],
        &[("SAFIX_OP_STUB_AMBIGUOUS", "1")],
    );
    assert_eq!(ended.refusal_code(), "onepassword_command_failed");
    ended.says("More than one item matches");
    assert_eq!(fixture.bao_recorded("argv"), Vec::<String>::new());
}

/// An item that is there without a value is not an absent one: `sync` refuses
/// to pull it, and the next store is not asked.
#[test]
fn an_empty_item_ends_the_run() {
    let fixture = two_stores();
    fixture.bao_seed("apps/api", 1, &json!({ "token": "" }));
    fixture.onepassword_seed_item("Team", "api", &login("from-op"));
    let ended = refused(&fixture, &["get", "api_token"], &[]);
    assert_eq!(ended.refusal_code(), "fallback_empty");
    ended.says("is there without a value");
    assert_eq!(fixture.onepassword_recorded("argv"), Vec::<String>::new());
}

/// The service gives a secret without a current version the code it gives a
/// name it does not hold.
#[test]
fn an_aws_secret_without_a_version_is_not_an_absent_one() {
    let fixture = declared(
        "[profiles.default]\nTOKEN = { fallback = [\"aws-secrets-manager\"] }\n\n\
         [aws-secrets-manager.mappings.token]\nmode = \"aws-secrets-manager-to-safix\"\n\
         safix = { user = \"alice\", name = \"token\" }\n\
         aws-secrets-manager = { name = \"app/token\" }\n",
    );
    let absent = refused(&fixture, &["get", "token"], &[]);
    assert_eq!(absent.refusal_code(), "value_missing");
    fixture.aws_seed_secret("app/token", &[]);
    let ended = refused(&fixture, &["get", "token"], &[]);
    assert_eq!(ended.refusal_code(), "secret_store_answer_unreadable");
    ended.says("no current value");
}

/// The store listing passes over a directory it cannot read, so an entry in one
/// looks absent until the path itself is asked about.
#[test]
fn a_pass_entry_in_an_unreadable_directory_is_not_an_absent_one() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = declared(
        "[profiles.default]\nTOKEN = { fallback = [\"pass\"] }\n\n\
         [pass]\nstore = \"PASS_STORE\"\n\
         [pass.mappings.token]\nmode = \"pass-to-safix\"\n\
         safix = { user = \"alice\", name = \"token\" }\npass = { path = \"team/token\" }\n",
    );
    fixture.pass_store_exists();
    let absent = refused(&fixture, &["get", "token"], &[]);
    assert_eq!(absent.refusal_code(), "value_missing");

    fixture.pass_seed("team/token", "from-pass\n");
    let got = run(&fixture, &["get", "token"], &[]).expect_success("get");
    assert!(stdout(&got).starts_with("from-pass"));

    let team = fixture.pass_store().join("team");
    let mode = |bits| std::fs::set_permissions(&team, std::fs::Permissions::from_mode(bits));
    mode(0o000).unwrap();
    // Root reads through the mode, so the case cannot be made.
    let readable = std::fs::read_dir(&team).is_ok();
    let ended = run(&fixture, &["get", "token"], &[]);
    mode(0o700).unwrap();
    if !readable {
        ended.says("could not look for the entry");
        assert!(!ended.succeeded());
    }
}

#[test]
fn an_optional_entry_no_store_holds_is_left_out_and_a_default_comes_last() {
    let fixture = declared(&format!(
        "[profiles.default]\n\
         API_TOKEN = {{ required = false, fallback = [\"openbao\"] }}\n\
         LEVEL = {{ default = \"info\", fallback = [\"openbao\"] }}\n{TOKEN_MAPPINGS}\n\
         [openbao.mappings.level]\nmode = \"openbao-to-safix\"\n\
         safix = {{ user = \"alice\", name = \"level\" }}\n\
         openbao = {{ name = \"apps/level\", key = \"v\" }}\n"
    ));
    let script = "printf '%s|%s' \"${API_TOKEN-unset}\" \"$LEVEL\"";
    let ran = run(&fixture, &printed(&["--all"], script), &[]).expect_success("run");
    assert_eq!(stdout(&ran), "unset|info");
    fixture.bao_seed("apps/level", 1, &json!({ "v": "verbose" }));
    let ran = run(&fixture, &printed(&["--all"], script), &[]).expect_success("run");
    assert_eq!(stdout(&ran), "unset|verbose");
}

/// `--no-fallback` starts no store: a required entry is missing, an optional
/// one is left out.
#[test]
fn no_fallback_asks_no_store() {
    let fixture = two_stores();
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let run_refused = refused(&fixture, &printed(&["--all", "--no-fallback"], "true"), &[]);
    assert_eq!(run_refused.refusal_code(), "value_missing");
    let env_refused = refused(
        &fixture,
        &["env", "--all", "--format", "json", "--no-fallback"],
        &[],
    );
    assert_eq!(env_refused.refusal_code(), "value_missing");
    let get_refused = refused(&fixture, &["get", "--no-fallback", "api_token"], &[]);
    assert_eq!(get_refused.refusal_code(), "no_value_yet");
    no_store_was_asked(&fixture);
}

/// A required entry no store could supply is refused before one is opened.
#[test]
fn an_entry_without_a_fallback_is_missing_before_a_store_is_asked() {
    let fixture = declared(&format!("{TWO_STORES}OTHER = {{}}\n{TOKEN_MAPPINGS}"));
    let missing = refused(&fixture, &printed(&["--all"], "true"), &[]);
    assert_eq!(missing.refusal_code(), "value_missing");
    missing.says("other");
    no_store_was_asked(&fixture);
}

/// A scope selects a fallback like any entry; an entry outside it is not
/// asked for, and a group is judged by what the store answered.
#[test]
fn a_scope_and_a_presence_group_count_what_a_store_answers() {
    let fixture = declared(&format!(
        "[profiles.default]\n\
         API_TOKEN = {{ required = {{ exactly_one = \"auth\" }}, fallback = [\"openbao\"] }}\n\
         PASSWORD = {{ required = {{ exactly_one = \"auth\" }} }}\n\
         OUTSIDE = {{ fallback = [\"1password\"] }}\n\n\
         [scopes.web]\nsecrets = [\"API_TOKEN\", \"PASSWORD\"]\n{TOKEN_MAPPINGS}\n\
         [onepassword.mappings.outside]\nmode = \"1password-to-safix\"\n\
         safix = {{ user = \"alice\", name = \"outside\" }}\n\
         onepassword = {{ vault = \"Team\", item = \"outside\" }}\n"
    ));
    let web = printed(&["--scope", "web"], "printf %s \"$API_TOKEN\"");
    let none = refused(&fixture, &web, &[]);
    assert_eq!(none.refusal_code(), "presence_violated");

    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let ran = run(&fixture, &web, &[]).expect_success("run");
    assert_eq!(stdout(&ran), "from-bao");

    fixture
        .run_env(&["set", "alice", "password"], Some("typed"), &[NO_NIX])
        .expect_success("set");
    let both = refused(&fixture, &web, &[]);
    assert_eq!(both.refusal_code(), "presence_violated");
    assert_eq!(fixture.onepassword_recorded("argv"), Vec::<String>::new());
}

/// Encoding, extraction, composition, a file and masking take a store's value
/// as they take a stored one.
#[test]
fn a_value_from_a_store_is_delivered_like_a_stored_one() {
    let fixture = declared(&format!(
        "[profiles.default]\n\
         API_TOKEN = {{ encoding = \"base64\", extract = {{ format = \"json\", pointer = \"/key\" }}, redact = true, fallback = [\"openbao\"] }}\n\
         URL = {{ composed = \"https://u:${{API_TOKEN}}@host\" }}\n\
         CERT = {{ as_path = true, fallback = [\"openbao\"] }}\n{TOKEN_MAPPINGS}\n\
         [openbao.mappings.cert]\nmode = \"openbao-to-safix\"\n\
         safix = {{ user = \"alice\", name = \"cert\" }}\n\
         openbao = {{ name = \"apps/cert\", key = \"v\" }}\n"
    ));
    // {"key":"inner-secret"}
    fixture.bao_seed(
        "apps/api",
        1,
        &json!({ "token": "eyJrZXkiOiJpbm5lci1zZWNyZXQifQ==" }),
    );
    fixture.bao_seed("apps/cert", 1, &json!({ "v": "cert-body" }));
    let script = "[ \"$API_TOKEN\" = inner-secret ] && [ \"$URL\" = https://u:inner-secret@host ] \
                  && [ \"$(cat \"$CERT\")\" = cert-body ] && printf 'ok %s' \"$API_TOKEN\"";
    let ran = run(&fixture, &printed(&["--all"], script), &[]).expect_success("run");
    assert_eq!(stdout(&ran), "ok [REDACTED]");

    // The composed entry alone reaches the store for what it is built from.
    let composed = run(
        &fixture,
        &printed(&["--only", "url", "--no-redact"], "printf %s \"$URL\""),
        &[],
    )
    .expect_success("run");
    assert_eq!(stdout(&composed), "https://u:inner-secret@host");
    let logged = records(&fixture, "fallback-composed");
    let last = logged.last().unwrap();
    assert_eq!(last["entries"], json!(["url"]));
    assert_eq!(last["fallback"], json!({ "api_token": "openbao" }));
}

/// A profile's entry rests on its own mapping, and one it inherits with an
/// empty list rests on none.
#[test]
fn a_profile_reads_its_own_mapping() {
    let fixture = declared(&format!(
        "{TWO_STORES}\n[profiles.production]\nAPI_TOKEN = {{ fallback = [\"openbao\"] }}\n\n\
         [profiles.bare]\nAPI_TOKEN = {{ fallback = [] }}\n{TOKEN_MAPPINGS}\n\
         [openbao.mappings.production]\nmode = \"openbao-to-safix\"\n\
         safix = {{ user = \"alice\", name = \"api_token--production\" }}\n\
         openbao = {{ name = \"production/api\", key = \"token\" }}\n"
    ));
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-default" }));
    fixture.bao_seed("production/api", 1, &json!({ "token": "from-production" }));
    let script = printed(&["--all"], "printf %s \"$API_TOKEN\"");
    for (profile, wanted) in [
        ("default", "from-default"),
        ("production", "from-production"),
    ] {
        let ran = run(&fixture, &script, &[("SAFIX_PROFILE", profile)]).expect_success("run");
        assert_eq!(stdout(&ran), wanted);
    }
    let bare = refused(&fixture, &script, &[("SAFIX_PROFILE", "bare")]);
    assert_eq!(bare.refusal_code(), "value_missing");
}

/// The stores are asked first, only what none of them holds is prompted for,
/// and only what was typed is stored.
#[test]
fn set_missing_prompts_only_for_what_no_store_holds() {
    let fixture = declared(&format!("{TWO_STORES}OTHER = {{}}\n{TOKEN_MAPPINGS}"));
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let stores = stores(&fixture);
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&stores));
    let ran = fixture.run_sync(
        &printed(
            &["--all", "--set-missing"],
            "printf '%s|%s' \"$API_TOKEN\" \"$OTHER\"",
        ),
        "typed\ntyped\n\u{4}",
        &environment,
    );
    let output = ran.combined();
    assert!(ran.succeeded(), "{output}");
    assert!(output.contains("from-bao|typed"), "{output}");
    assert!(output.contains("other ->"), "{output}");
    assert!(!output.contains("api_token ->"), "{output}");
    assert_eq!(fixture.value(ALICE_FILE, "other"), "typed");
    let ciphertext = fixture.repo.join(ALICE_FILE);
    assert!(
        !std::fs::read_to_string(ciphertext)
            .unwrap()
            .contains("api_token"),
        "the store's value was written into safix"
    );
    let argv = fixture.bao_recorded("argv");
    let sessions = argv
        .iter()
        .filter(|vector| vector.starts_with("token lookup"))
        .count();
    assert_eq!(sessions, 1, "the stores were asked again after the prompt");
}

/// `check` lists the entry, passes, and asks no store; the value `sync` pulls
/// ends the finding.
#[test]
fn check_lists_an_entry_resting_on_a_fallback() {
    let fixture = two_stores();
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let listed = run(&fixture, &["check"], &[]).expect_success("check");
    listed.says("'api_token' of alice rests on a fallback");
    listed.says("openbao, then 1password");
    listed.says("safix sync openbao token");
    let report = run(&fixture, &["check", "--json"], &[]).expect_success("check --json");
    let document = report.json();
    let finding = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "safix::check::rests_on_fallback")
        .expect("the finding");
    assert_eq!(finding["fails"], false);
    assert_eq!(
        finding["fallback"],
        json!([
            { "target": "openbao", "mapping": "token" },
            { "target": "1password", "mapping": "token" },
        ])
    );
    assert_eq!(document["entries"][0]["value"], "valueless");
    if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
        let directory = std::path::PathBuf::from(root).join("check");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("rests-on-fallback.json"), &report.stdout).unwrap();
    }
    no_store_was_asked(&fixture);

    run(&fixture, &["sync", "openbao", "token"], &[]).expect_success("sync");
    run(&fixture, &["check"], &[])
        .expect_success("check after sync")
        .silent_about("rests on a fallback");
}

/// A credential helper answers a tool, with no operator to read which store
/// answered, so it asks none.
#[test]
fn a_credential_helper_asks_no_store() {
    let fixture = two_stores();
    fixture.bao_seed("apps/api", 1, &json!({ "token": "from-bao" }));
    let ended = run(&fixture, &["credential", "cargo", "--all"], &[]);
    ended.silent_about("from-bao");
    no_store_was_asked(&fixture);
}

/// One entry resting on `target`, whose table holds `settings` and whose
/// mapping names `side`.
fn resting_on(target: &str, settings: &str, side: &str) -> Fixture {
    declared(&format!(
        "[profiles.default]\nTOKEN = {{ fallback = [\"{target}\"] }}\n\n\
         [{target}]\n{settings}\n\n\
         [{target}.mappings.token]\nmode = \"{target}-to-safix\"\n\
         safix = {{ user = \"alice\", name = \"token\" }}\n\
         {target} = {{ {side} }}\n"
    ))
}

/// A refusal as one line, without the report's wrapping.
fn flat(run: &Run) -> String {
    let words: Vec<&str> = run
        .stderr
        .split_whitespace()
        .filter(|word| *word != "│")
        .collect();
    words.join(" ")
}

/// `run`, `env` and `get` refused with `code` alike, with no client started
/// and no command run.
fn contacts_nobody(fixture: &Fixture, switches: &[(&str, &str)], code: &str) -> Run {
    let script = printed(&["--all"], "echo started");
    for arguments in [
        script.as_slice(),
        &["env", "--all", "--format", "json"],
        &["get", "token"],
    ] {
        let ended = refused(fixture, arguments, switches);
        assert_eq!(ended.refusal_code(), code, "{arguments:?}");
        assert_eq!(stdout(&ended), "", "{arguments:?}");
        no_store_was_asked(fixture);
    }
    refused(fixture, &["get", "token"], switches)
}

/// A host the repository names is contacted only when the client's own
/// variable names the same one, and otherwise no client is started.
#[test]
fn a_declared_server_is_asked_only_where_the_operator_names_it() {
    let server = "https://store.example.com";
    for (target, setting, side, variables) in [
        (
            "openbao",
            "address",
            "name = \"app\", key = \"token\"",
            &["BAO_ADDR", "VAULT_ADDR"][..],
        ),
        (
            "hashicorp-vault",
            "address",
            "name = \"app\", key = \"token\"",
            &["VAULT_ADDR"],
        ),
        ("setec", "server", "name = \"app/token\"", &["SETEC_SERVER"]),
        (
            "aws-secrets-manager",
            "endpoint",
            "name = \"app/token\"",
            &["AWS_ENDPOINT_URL_SECRETS_MANAGER", "AWS_ENDPOINT_URL"],
        ),
        (
            "aws-parameter-store",
            "endpoint",
            "name = \"/app/token\"",
            &["AWS_ENDPOINT_URL_SSM", "AWS_ENDPOINT_URL"],
        ),
    ] {
        let fixture = resting_on(target, &format!("{setting} = \"{server}\""), side);
        let code = "fallback_server_unconfirmed";
        let unset = contacts_nobody(&fixture, &[], code);
        for said in [server, target, variables[0], "is not set", "safix sync"] {
            assert!(flat(&unset).contains(said), "{said}: {}", unset.stderr);
        }
        for variable in variables {
            let elsewhere = [(*variable, "https://store.example.com.evil.test")];
            let refusal = flat(&contacts_nobody(&fixture, &elsewhere, code));
            let said = format!("{variable} names another server");
            assert!(refusal.contains(&said), "{refusal}");
        }
        // The client reads the first of its variables that is present.
        if let [first, second] = variables {
            contacts_nobody(
                &fixture,
                &[(*first, "https://other.example.com"), (*second, server)],
                code,
            );
        }
        for variable in variables {
            let named = [(*variable, "HTTPS://Store.Example.com:443/")];
            let asked = refused(&fixture, &["get", "token"], &named);
            assert_eq!(asked.refusal_code(), "value_missing", "{target} {variable}");
        }
        let vectors = format!(
            "{:?}{:?}{}",
            fixture.bao_recorded("argv"),
            fixture.aws_recorded("argv"),
            std::fs::read_to_string(spool(&fixture).join("argv")).unwrap_or_default()
        );
        assert!(vectors.contains(server), "{target}: {vectors}");
        assert!(!vectors.contains("Store.Example"), "{target}: {vectors}");
    }
}

/// Every store an entry names is settled before the first one is opened.
#[test]
fn a_later_server_is_refused_before_an_earlier_store_is_asked() {
    let fixture = declared(&format!(
        "[profiles.default]\nAPI_TOKEN = {{ fallback = [\"1password\", \"openbao\"] }}\n{}",
        TOKEN_MAPPINGS.replace(
            "mount = \"secret\"",
            "address = \"https://bao.example.com\""
        )
    ));
    fixture.onepassword_seed_item("Team", "api", &login("from-op"));
    let ended = refused(&fixture, &["get", "api_token"], &[]);
    assert_eq!(ended.refusal_code(), "fallback_server_unconfirmed");
    no_store_was_asked(&fixture);
    let named = [("BAO_ADDR", "https://bao.example.com")];
    let got = run(&fixture, &["get", "api_token"], &named).expect_success("get");
    assert_eq!(stdout(&got), "from-op");
}

/// `sync` is the deliberate act the refusal points at: it needs no variable.
#[test]
fn a_sync_reaches_the_declared_server_as_before() {
    let fixture = resting_on(
        "openbao",
        "address = \"https://bao.example.com\"",
        "name = \"app\", key = \"token\"",
    );
    fixture.bao_seed("app", 1, &json!({ "token": "from-bao" }));
    let stores = stores(&fixture);
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&stores));
    fixture
        .run_sync(&["sync", "openbao"], "", &environment)
        .expect_success("sync");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "from-bao");
}

/// A kubeconfig can name a program `kubectl` runs, so one inside the
/// repository is never read by a delivery, however the variable spells it.
#[test]
fn a_client_configured_from_the_repository_is_not_started() {
    let fixture = resting_on(
        "kubernetes",
        "context = \"fixture\"",
        "namespace = \"app\", secret = \"web\", key = \"token\"",
    );
    let code = "fallback_config_in_repository";
    let outside = fixture.work.join("kubeconfig");
    std::fs::write(&outside, "").unwrap();
    std::fs::write(fixture.repo.join("kubeconfig"), "").unwrap();
    let link = fixture.work.join("linked");
    std::os::unix::fs::symlink(fixture.repo.join("kubeconfig"), &link).unwrap();
    let outside = outside.to_string_lossy().into_owned();
    for inside in [
        "kubeconfig".to_owned(),
        fixture
            .repo
            .join("kubeconfig")
            .to_string_lossy()
            .into_owned(),
        link.to_string_lossy().into_owned(),
        format!("{outside}:./kubeconfig"),
    ] {
        contacts_nobody(&fixture, &[("KUBECONFIG", &inside)], code).says("KUBECONFIG");
    }
    for named in [&[][..], &[("KUBECONFIG", outside.as_str())]] {
        let asked = refused(&fixture, &["get", "token"], named);
        assert_eq!(asked.refusal_code(), "value_missing");
    }

    let aws = resting_on("aws-secrets-manager", "", "name = \"app/token\"");
    for variable in ["AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"] {
        contacts_nobody(&aws, &[(variable, "aws/config")], code).says(variable);
    }

    let azure = resting_on("azure-key-vault", "vault = \"team\"", "name = \"token\"");
    let asked = refused(&azure, &["get", "token"], &[]);
    assert_eq!(asked.refusal_code(), "value_missing");
    let local = azure.repo.join(".azure");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("config"), "[cloud]\nname = Other\n").unwrap();
    let before = azure.cloud_recorded("AZ", "argv").len();
    let ended = refused(&azure, &["get", "token"], &[]);
    assert_eq!(ended.refusal_code(), code);
    assert_eq!(azure.cloud_recorded("AZ", "argv").len(), before);
}

/// A setting the client writes into the vendor's host name, or would read as
/// an option of its own, is refused before the client is started.
#[test]
fn a_setting_cannot_carry_a_host_or_an_option() {
    for (target, settings, side) in [
        (
            "aws-secrets-manager",
            "region = \"evil.test/\"",
            "name = \"app/token\"",
        ),
        (
            "aws-parameter-store",
            "profile = \"--endpoint-url=https://evil.test\"",
            "name = \"/app/token\"",
        ),
        (
            "google-secret-manager",
            "project = \"team\"\nlocation = \"evil.test/\"",
            "name = \"token\"",
        ),
        (
            "azure-key-vault",
            "vault = \"evil.test/\"",
            "name = \"token\"",
        ),
    ] {
        let fixture = resting_on(target, settings, side);
        contacts_nobody(&fixture, &[], "store_declaration_unreadable");
    }
}

/// Heroku's one answer lists every var of the app, so a var it leaves out is
/// absent and the next store is asked; an app the token may not read, and one that
/// is not there, end the run instead.
#[test]
fn a_heroku_var_is_absent_only_where_the_app_was_read() {
    let fixture = declared(
        "[profiles.default]\nAPI_TOKEN = { fallback = [\"heroku\", \"1password\"] }\n\n\
         [heroku.mappings.token]\nmode = \"heroku-to-safix\"\n\
         safix = { user = \"alice\", name = \"api_token\" }\n\
         heroku = { app = \"web\", name = \"API_TOKEN\" }\n\n\
         [onepassword.mappings.token]\nmode = \"1password-to-safix\"\n\
         safix = { user = \"alice\", name = \"api_token\" }\n\
         onepassword = { vault = \"Team\", item = \"api\" }\n",
    );
    fixture.onepassword_seed_item("Team", "api", &login("from-1password"));
    let heroku = fixture.curl_env("HEROKU_API_KEY");
    let environment = borrowed(&heroku);
    let script = printed(&["--all"], "printf %s \"$API_TOKEN\"");

    fixture.curl_seed(
        "web",
        &json!({ "releases": [{ "API_TOKEN": "from-heroku", "B": "c" }] }),
    );
    let held = run(&fixture, &script, &environment).expect_success("a var Heroku holds");
    assert_eq!(stdout(&held), "from-heroku");
    held.says("read from heroku at web/API_TOKEN.");

    fixture.curl_seed("web", &json!({ "releases": [{ "B": "c" }] }));
    let absent = run(&fixture, &script, &environment).expect_success("a var Heroku lacks");
    assert_eq!(stdout(&absent), "from-1password");
    absent.says("heroku holds no item at web/API_TOKEN");

    let mut forbidden = environment.clone();
    forbidden.push(("SAFIX_CURL_STUB_FORBIDS", "1"));
    refused(&fixture, &script, &forbidden)
        .says("status 403 (forbidden)")
        .silent_about("from-1password");

    std::fs::remove_file(fixture.curl_spool().join("held/web")).unwrap();
    refused(&fixture, &script, &environment)
        .says("status 404 (not_found)")
        .silent_about("from-1password");
    assert!(
        fixture
            .curl_recorded("requests")
            .iter()
            .all(|request| request == "GET /apps/web/config-vars")
    );
}
