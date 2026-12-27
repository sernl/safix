//! A run that can take a value from a mapped store and from its operator:
//! `fallback` beside `prompt`, `stored = false`, `--ask-missing`,
//! `--set-missing` and `--no-fallback`, and every verb that asks neither.
//!
//! The rule each test holds a pair to: the reason is settled first, a store is
//! asked before a person, and a person is asked only for what every store says
//! it does not hold.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Pick, Picked, Run, borrowed};
use serde_json::{Value, json};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// How long a run is given before it is ended, in seconds; see
/// `held_terminal.rs`.
const DEADLINE: &str = "180";

/// A coding agent's session, in which a value needs a stated reason.
const AGENT: (&str, &str) = ("CLAUDECODE", "1");

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

/// Alice declaring `entries` in the default profile, with a pull from
/// `OpenBao` for each name in `mapped`, at `apps/<name>`.
fn declared(entries: &str, mapped: &[&str]) -> Fixture {
    let fixture = Fixture::new();
    let mappings: Vec<String> = mapped
        .iter()
        .map(|name| {
            format!(
                "[openbao.mappings.{name}]\nmode = \"openbao-to-safix\"\n\
                 safix = {{ user = \"alice\", name = \"{name}\" }}\n\
                 openbao = {{ name = \"apps/{name}\", key = \"value\" }}\n"
            )
        })
        .collect();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{}\"\n\n\
             [profiles.default]\n{entries}\n\n{}",
            fixture.alice,
            mappings.join("\n")
        ),
    )
    .unwrap();
    commit(&fixture, "declare");
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    commit(&fixture, "policy");
    fixture
}

fn holds(fixture: &Fixture, name: &str, value: &str) {
    fixture.bao_seed(&format!("apps/{name}"), 1, &json!({ "value": value }));
}

/// A run with no terminal.
fn piped(fixture: &Fixture, arguments: &[&str], switches: &[(&str, &str)]) -> Run {
    let store = fixture.openbao_env();
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&store));
    environment.extend_from_slice(switches);
    fixture.run_graphical_env(arguments, &environment)
}

/// `safix run <words> -- sh -c <script>`, with the staging a machine without a
/// memory-backed directory needs.
fn command<'a>(words: &[&'a str], script: &'a str) -> Vec<&'a str> {
    let mut arguments = vec!["run"];
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        arguments.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    arguments.extend_from_slice(words);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    arguments
}

/// [`command`] at a terminal, typing `answers[n]` once `prompts[n]` is shown.
fn ask(
    fixture: &Fixture,
    words: &[&str],
    script: &str,
    prompts: &[&str],
    answers: &[&str],
    switches: &[(&str, &str)],
) -> Picked {
    let store = fixture.openbao_env();
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&store));
    environment.extend_from_slice(switches);
    let drawn: Vec<Option<&str>> = prompts.iter().map(|prompt| Some(*prompt)).collect();
    let typed: Vec<Vec<&str>> = answers.iter().map(|answer| vec![*answer]).collect();
    let typed: Vec<&[&str]> = typed.iter().map(Vec::as_slice).collect();
    fixture.pick(&Pick {
        arguments: &command(words, script),
        keystrokes: &typed,
        drawn_before: &drawn,
        extra: &environment,
        prompts_on_terminal: true,
        deadline: Some(DEADLINE),
        ..Pick::default()
    })
}

fn stdout(run: &Run) -> String {
    String::from_utf8(run.stdout.clone()).unwrap()
}

fn asked_the_store(fixture: &Fixture) -> bool {
    !fixture.bao_recorded("argv").is_empty()
}

/// The access records of the runs [`ask`] made, each copied into the schema
/// corpus.
fn records(fixture: &Fixture, label: &str) -> Vec<Value> {
    std::fs::read_to_string(fixture.picker_state().join("safix/access.jsonl"))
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

/// One entry of each source in one run.
///
/// Drill: asking before the stores turns this red at the first prompt.
#[test]
fn a_run_asks_the_stores_and_then_the_operator_and_records_both() {
    let fixture = declared(
        "CODE = { stored = false }\nHELD = { fallback = [\"openbao\"] }\n\
         KEPT = { prompt = true, fallback = [\"openbao\"] }",
        &["held", "kept"],
    );
    holds(&fixture, "held", "from-bao");
    let picked = ask(
        &fixture,
        &["--all"],
        "printf '%s|%s|%s' \"$CODE\" \"$HELD\" \"$KEPT\"",
        &["value: ", "again: ", "code (CODE): "],
        &["typed-kept\r", "typed-kept\r", "typed-code\r"],
        &[],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked.run), "typed-code|from-bao|typed-kept");
    let at = |text: &str| {
        picked
            .drawn
            .find(text)
            .unwrap_or_else(|| panic!("{text}: {}", picked.drawn))
    };
    assert!(at("read from openbao at apps/held#value") < at("value: "));
    assert!(at("openbao holds no item at apps/kept#value") < at("value: "));

    assert_eq!(fixture.exact_value(ALICE_FILE, "kept"), "typed-kept");
    let document = std::fs::read_to_string(fixture.repo.join(ALICE_FILE)).unwrap();
    assert!(!document.contains("held:"), "a store's value was stored");
    let logged = records(&fixture, "supplied-both");
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0]["fallback"], json!({ "held": "openbao" }));
    assert_eq!(logged[0]["asked"], json!(["code"]));
}

/// `prompt = true` beside `fallback`: a store that holds the value is enough,
/// one that does not leads to the question, whose answer is stored, and after
/// that neither is asked.
#[test]
fn a_prompted_entry_is_asked_for_only_when_no_store_holds_it() {
    let entry = "TOKEN = { prompt = true, fallback = [\"openbao\"] }";
    let script = "printf %s \"$TOKEN\"";
    let held = declared(entry, &["token"]);
    holds(&held, "token", "from-bao");
    let head = held.head();
    let ran = piped(&held, &command(&["--all"], script), &[]).expect_success("run");
    assert_eq!(stdout(&ran), "from-bao");
    assert_eq!(held.head(), head, "a store's value was committed");

    let absent = declared(entry, &["token"]);
    let marker = absent.scratch("started");
    let touch = format!("touch {}", marker.display());
    let refused = piped(&absent, &command(&["--all"], &touch), &[]);
    assert_eq!(refused.refusal_code(), "prompt_needs_terminal");
    assert!(asked_the_store(&absent), "the question was not yet certain");
    assert!(!marker.exists());

    let picked = ask(
        &absent,
        &["--all"],
        script,
        &["value: ", "again: "],
        &["typed\r", "typed\r"],
        &[],
    );
    assert_eq!(stdout(&picked.run), "typed", "{}", picked.drawn);
    assert_eq!(absent.exact_value(ALICE_FILE, "token"), "typed");
    let before = absent.bao_recorded("argv").len();
    let again = piped(&absent, &command(&["--all"], script), &[]).expect_success("again");
    assert_eq!(stdout(&again), "typed");
    assert_eq!(absent.bao_recorded("argv").len(), before);
}

/// A question answered with nothing stores nothing, and the refusal still
/// names the store that was asked.
#[test]
fn an_unanswered_question_names_the_stores_that_were_asked() {
    let fixture = declared(
        "TOKEN = { prompt = true, fallback = [\"openbao\"] }",
        &["token"],
    );
    let head = fixture.head();
    let picked = ask(
        &fixture,
        &["--all"],
        "echo started",
        &["value: "],
        &["\r"],
        &[],
    );
    assert_eq!(picked.run.code, Some(1));
    assert_eq!(stdout(&picked.run), "");
    assert!(
        picked.drawn.contains("token: openbao at apps/token#value"),
        "{}",
        picked.drawn
    );
    assert_eq!(fixture.head(), head);
}

/// A store that cannot answer ends the run; no question stands in for it.
#[test]
fn a_store_that_cannot_answer_is_not_a_question() {
    let entry = "TOKEN = { prompt = true, fallback = [\"openbao\"] }";
    for flags in [&["--all"][..], &["--ask-missing", "--all"]] {
        let fixture = declared(entry, &["token"]);
        let picked = ask(
            &fixture,
            flags,
            "echo started",
            &[],
            &[],
            &[("SAFIX_BAO_STUB_SEALED", "1")],
        );
        assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
        assert_eq!(stdout(&picked.run), "");
        assert!(!picked.drawn.contains("(TOKEN): "), "{}", picked.drawn);
        assert!(!picked.drawn.contains("value: "), "{}", picked.drawn);
    }
}

/// `--ask-missing` beside `fallback`: only what no store holds is asked for,
/// and neither value is kept.
#[test]
fn ask_missing_asks_for_what_no_store_holds_and_keeps_nothing() {
    let fixture = declared(
        "ABSENT = { fallback = [\"openbao\"] }\nHELD = { fallback = [\"openbao\"] }",
        &["absent", "held"],
    );
    holds(&fixture, "held", "from-bao");
    let head = fixture.head();
    let picked = ask(
        &fixture,
        &["--ask-missing", "--all"],
        "printf '%s|%s' \"$ABSENT\" \"$HELD\"",
        &["absent (ABSENT): "],
        &["typed\r"],
        &[],
    );
    assert_eq!(stdout(&picked.run), "typed|from-bao", "{}", picked.drawn);
    assert_eq!(fixture.head(), head);
    let logged = records(&fixture, "supplied-ask-missing");
    assert_eq!(logged[0]["asked"], json!(["absent"]));
    assert_eq!(logged[0]["fallback"], json!({ "held": "openbao" }));
}

/// Under `--no-fallback` an entry is asked for, by each way of asking, as if
/// it named no store, and no store is started.
#[test]
fn no_fallback_leaves_only_the_operator() {
    let script = "printf %s \"$TOKEN\"";
    for (entry, flag, prompts, stored) in [
        (
            "TOKEN = { prompt = true, fallback = [\"openbao\"] }",
            None,
            &["value: ", "again: "][..],
            true,
        ),
        (
            "TOKEN = { fallback = [\"openbao\"] }",
            Some("--set-missing"),
            &["value: ", "again: "],
            true,
        ),
        (
            "TOKEN = { fallback = [\"openbao\"] }",
            Some("--ask-missing"),
            &["token (TOKEN): "],
            false,
        ),
    ] {
        let fixture = declared(entry, &["token"]);
        holds(&fixture, "token", "from-bao");
        let head = fixture.head();
        let mut words = vec!["--no-fallback", "--all"];
        words.extend(flag);
        let answers = vec!["typed\r"; prompts.len()];
        let picked = ask(&fixture, &words, script, prompts, &answers, &[]);
        assert_eq!(stdout(&picked.run), "typed", "{flag:?}: {}", picked.drawn);
        assert!(!asked_the_store(&fixture), "{flag:?}");
        assert_eq!(fixture.head() != head, stored, "{flag:?}");

        let piped = piped(&fixture, &["get", "--no-fallback", "token"], &[]);
        assert_eq!(piped.succeeded(), stored);
        assert!(!asked_the_store(&fixture), "{flag:?}");
    }
}

/// A question no store can take away is refused for want of a terminal before
/// a store is asked, and names that entry alone.
#[test]
fn a_certain_question_without_a_terminal_asks_no_store() {
    let fixture = declared(
        "HELD = { fallback = [\"openbao\"] }\nOTP = { stored = false }",
        &["held"],
    );
    holds(&fixture, "held", "from-bao");
    let refused = piped(&fixture, &command(&["--all"], "true"), &[]);
    assert_eq!(refused.refusal_code(), "prompt_needs_terminal");
    refused.says("otp").silent_about("held");
    assert!(!asked_the_store(&fixture));
}

/// The reason comes before the stores and before every question, so a run
/// refused for want of one has contacted nobody and stored nothing.
#[test]
fn a_run_without_its_reason_asks_nobody() {
    for entry in [
        "TOKEN = { prompt = true, fallback = [\"openbao\"] }",
        "TOKEN = { prompt = true }",
        "TOKEN = { stored = false }",
    ] {
        let mapped: &[&str] = if entry.contains("fallback") {
            &["token"]
        } else {
            &[]
        };
        let fixture = declared(entry, mapped);
        let head = fixture.head();
        let picked = ask(&fixture, &["--all"], "echo started", &[], &[], &[AGENT]);
        assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
        assert!(picked.drawn.contains("--reason"), "{}", picked.drawn);
        assert!(!picked.drawn.contains("value: "), "{}", picked.drawn);
        assert!(!picked.drawn.contains("(TOKEN): "), "{}", picked.drawn);
        assert!(!asked_the_store(&fixture));
        assert_eq!(fixture.head(), head);
    }
}

/// An `exactly_one` group of an entry a store may hold and one a run asks for:
/// the store's answer decides whether there is a question.
#[test]
fn a_group_is_settled_by_the_store_before_the_operator() {
    let entries = "CODE = { stored = false, required = { exactly_one = \"login\" } }\n\
                   TOKEN = { fallback = [\"openbao\"], required = { exactly_one = \"login\" } }";
    let script = "printf '%s|%s' \"${CODE-unset}\" \"${TOKEN-unset}\"";
    let fixture = declared(entries, &["token"]);
    fixture
        .run_env(&["check"], None, &[NO_NIX])
        .silent_about("presence group");

    let absent = piped(&fixture, &command(&["--all"], script), &[]);
    assert_eq!(absent.refusal_code(), "prompt_needs_terminal");
    assert!(asked_the_store(&fixture));
    let picked = ask(
        &fixture,
        &["--all"],
        script,
        &["code (CODE): "],
        &["typed\r"],
        &[],
    );
    assert_eq!(stdout(&picked.run), "typed|unset", "{}", picked.drawn);

    holds(&fixture, "token", "from-bao");
    let ran = piped(&fixture, &command(&["--all"], script), &[]).expect_success("run");
    assert_eq!(stdout(&ran), "unset|from-bao");
}

/// An entry composed, extracted or converted from another needs that one: its
/// store is asked, its question is put, and its absence is the refusal.
#[test]
fn a_derived_entry_takes_its_source_from_either() {
    let fixture = declared(
        "DOC = { fallback = [\"openbao\"] }\nOTP = { stored = false }\n\
         URL = { composed = \"https://${PASSWORD}:${OTP}@host\" }\n\
         PASSWORD = { from = \"DOC\", extract = { format = \"json\", pointer = \"/a\" } }\n\
         LEAF = { type = \"x509_certificate\", from = \"DOC\" }",
        &["doc"],
    );
    for entry in ["leaf", "password"] {
        let absent = piped(&fixture, &command(&["--only", entry], "true"), &[]);
        assert_eq!(absent.refusal_code(), "value_missing", "{entry}");
        absent.says("openbao at apps/doc#value");
    }
    let asked = ask(
        &fixture,
        &["--ask-missing", "--only", "leaf"],
        "echo started",
        &["doc (DOC): "],
        &["no-certificate\r"],
        &[],
    );
    assert!(
        asked.drawn.contains("safix::key_unconvertible"),
        "{}",
        asked.drawn
    );

    holds(&fixture, "doc", "{\"a\": \"pw\"}");
    let converted = piped(&fixture, &command(&["--only", "leaf"], "true"), &[]);
    assert_eq!(converted.refusal_code(), "key_unconvertible");
    let picked = ask(
        &fixture,
        &["--only", "url"],
        "printf %s \"$URL\"",
        &["otp (OTP): "],
        &["123456\r"],
        &[],
    );
    assert_eq!(
        stdout(&picked.run),
        "https://pw:123456@host",
        "{}",
        picked.drawn
    );
}

/// The verbs that ask nobody: `env` and `get` read a store and never put the
/// question, `env --all` still leaves out what only a run can supply, and
/// `credential` and `view` do neither.
#[test]
fn no_other_verb_asks_the_operator() {
    let fixture = declared(
        "OTP = { stored = false }\nCARGO_REGISTRY_TOKEN = { prompt = true, fallback = [\"openbao\"] }",
        &["cargo_registry_token"],
    );
    let name = "cargo_registry_token";
    let env = ["env", "--all", "--format", "json"];
    for arguments in [&["get", name][..], &env] {
        let absent = piped(&fixture, arguments, &[]);
        assert_eq!(absent.refusal_code(), "value_missing", "{arguments:?}");
        absent.says("openbao at apps/cargo_registry_token#value");
    }
    let only = ["env", "--only", "otp", "--format", "json"];
    assert_eq!(
        piped(&fixture, &only, &[]).refusal_code(),
        "entry_not_stored"
    );

    holds(&fixture, name, "from-bao");
    let got = piped(&fixture, &["get", name], &[]).expect_success("get");
    assert_eq!(stdout(&got), "from-bao");
    let printed = piped(&fixture, &env, &[]).expect_success("env");
    printed.says("left out").says("otp");
    assert_eq!(
        serde_json::from_slice::<Value>(&printed.stdout).unwrap(),
        json!({ "CARGO_REGISTRY_TOKEN": "from-bao" })
    );

    let before = fixture.bao_recorded("argv").len();
    let request = "{\"v\":1,\"registry\":{\"index-url\":\"https://example.com\"},\"kind\":\"get\",\"operation\":\"read\"}\n";
    let store = fixture.openbao_env();
    let mut environment = vec![NO_NIX];
    environment.extend(borrowed(&store));
    fixture
        .run_env(
            &["credential", "cargo", "--only", name],
            Some(request),
            &environment,
        )
        .silent_about("from-bao");
    let viewed = piped(&fixture, &["view", "alice", name], &[]);
    assert!(!viewed.succeeded());
    viewed.silent_about("from-bao");
    assert_eq!(fixture.bao_recorded("argv").len(), before);
}
