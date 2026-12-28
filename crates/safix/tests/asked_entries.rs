//! Entries `safix run` asks for: `prompt`, whose answer is stored as `set`
//! stores one, and `stored = false` with `--ask-missing`, whose answers go to
//! the command and nowhere else.
//!
//! Each run that asks is driven on a pseudo-terminal it claims as its
//! controlling terminal, with its standard output a pipe, so what the command
//! printed is read apart from what the terminal showed. Every value typed is a
//! literal written here and is looked for in the repository, its history and
//! the access log afterwards.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture, Held, Pick, Picked, Run};
use serde_json::{Value, json};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// How long a run is given before it is ended, in seconds; see
/// `held_terminal.rs`.
const DEADLINE: &str = "180";

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

/// A run with no terminal, whose refusal carries its code.
fn refused(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_graphical_env(arguments, &[NO_NIX])
}

/// Alice declaring `entries` in the default profile of a `safix.toml`, beside
/// `kept`, which holds `kept-value`.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{}\"\n\n\
             [profiles.default]\nKEPT = {{}}\n{entries}\n",
            fixture.alice
        ),
    )
    .unwrap();
    commit(&fixture, "declare");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix");
    commit(&fixture, "policy");
    run(&fixture, &["set", "alice", "kept"], Some("kept-value")).expect_success("set");
    fixture
}

/// `safix run <words> -- sh -c <script>` at a terminal, typing `answers[n]`
/// once `prompts[n]` is shown.
fn ask(
    fixture: &Fixture,
    words: &[&str],
    script: &str,
    prompts: &[&str],
    answers: &[&[&str]],
) -> Picked {
    let mut arguments = vec!["run"];
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        arguments.push("--allow-disk-staging");
    }
    arguments.extend_from_slice(words);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    let drawn: Vec<Option<&str>> = prompts.iter().map(|prompt| Some(*prompt)).collect();
    fixture.pick(&Pick {
        arguments: &arguments,
        keystrokes: answers,
        drawn_before: &drawn,
        extra: &[NO_NIX],
        prompts_on_terminal: true,
        deadline: Some(DEADLINE),
        ..Pick::default()
    })
}

fn stdout(picked: &Picked) -> String {
    String::from_utf8(picked.run.stdout.clone()).unwrap()
}

/// The access records of the runs [`ask`] made, each copied into the schema
/// corpus.
fn records(fixture: &Fixture, label: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(fixture.picker_state().join("safix/access.jsonl"))
        .unwrap_or_default();
    text.lines()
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

/// Whether any file under `directory` holds `needle`.
fn holds(directory: &std::path::Path, needle: &str) -> bool {
    std::fs::read_dir(directory).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                return holds(&path, needle);
            }
            std::fs::read(&path).is_ok_and(|bytes| {
                bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            })
        })
    })
}

// ── stored = false ─────────────────────────────────────────────────────────

#[test]
fn an_unstored_entry_is_asked_for_at_each_run_and_kept_nowhere() {
    let fixture = declared("OTP = { stored = false, description = \"the six digits\" }");
    let head = fixture.head();
    for answer in ["CANARY-first-1", "CANARY-second-2"] {
        let typed = format!("{answer}\r");
        let picked = ask(
            &fixture,
            &["--all"],
            "printf '%s|%s' \"$OTP\" \"$KEPT\"",
            &["otp (the six digits): "],
            &[&[&typed]],
        );
        assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
        assert_eq!(stdout(&picked), format!("{answer}|kept-value"));
        assert_eq!(picked.drawn.matches("otp (").count(), 1, "{}", picked.drawn);
        assert!(!picked.drawn.contains(answer), "echoed\n{}", picked.drawn);
        assert!(picked.restored, "the terminal was left without echo");
        assert!(!holds(&fixture.work, answer), "{answer} was written");
    }
    assert_eq!(fixture.head(), head);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
    let records = records(&fixture, "asked-each-run");
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0]["asked"], json!(["otp"]));
    assert_eq!(records[0]["entries"], json!(["kept", "otp"]));
}

/// A run that asks for nothing writes the record it always wrote.
#[test]
fn a_run_that_asks_for_nothing_records_no_question() {
    let fixture = declared("OTP = { stored = false }");
    let picked = ask(
        &fixture,
        &["--only", "kept"],
        "printf '%s' \"${OTP-unset}\"",
        &[],
        &[],
    );
    assert_eq!(stdout(&picked), "unset", "{}", picked.drawn);
    let records = records(&fixture, "asked-nothing");
    assert!(records[0].get("asked").is_none(), "{records:?}");
}

/// Drill: skipping the terminal test turns this red on the code.
#[test]
fn no_terminal_is_refused_naming_every_entry_before_anything_is_decrypted() {
    let fixture =
        declared("OTP = { stored = false }\nPIN = { stored = false }\nTOKEN = { prompt = true }");
    let marker = fixture.scratch("started");
    let script = format!("touch {}", marker.display());
    let run = refused(&fixture, &["run", "--all", "--", "sh", "-c", &script]);
    assert_eq!(run.refusal_code(), "prompt_needs_terminal");
    run.says("otp").says("pin").says("token");
    assert!(!marker.exists());
    let run = refused(
        &fixture,
        &["run", "--ask-missing", "--only", "otp", "--", "true"],
    );
    assert_eq!(run.refusal_code(), "prompt_needs_terminal");
}

/// Keys typed while the run evaluates are not the answer, in the nix form.
#[test]
fn what_was_typed_ahead_answers_nothing() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.declare_contract(&json!({
        "project": null,
        "profiles": { "default": { "otp": {
            "placement": null, "holders": [], "variable": "OTP", "description": null,
            "required": true, "presence": { "atLeastOne": [], "exactlyOne": [] },
            "default": null, "type": null, "generate": null, "asPath": false,
            "redact": null, "composed": null, "encoding": null, "extract": null,
            "stored": false,
        } } },
        "scopes": {}, "redactedScopes": [],
    }));
    let nix = fixture.held_nix();
    let picked = fixture.pick(&Pick {
        arguments: &[
            "run",
            "--ask-missing",
            "--only",
            "otp",
            "--",
            "sh",
            "-c",
            "printf %s \"$OTP\"",
        ],
        extra: &[("SAFIX_NIX", nix.program.as_str())],
        prompts_on_terminal: true,
        held: Some(Held {
            keystrokes: "CANARY-early\r",
            reached: &|| nix.reached(),
            release: Some(&|| nix.release()),
        }),
        keystrokes: &[&["CANARY-typed\r"]],
        drawn_before: &[Some("otp (OTP): ")],
        deadline: Some(DEADLINE),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "CANARY-typed");
    assert!(!picked.drawn.contains("CANARY-early"), "{}", picked.drawn);
}

/// The question goes to the terminal, so what is piped in is the command's.
/// The run asked is started by another, which holds the terminal for it.
#[test]
fn a_pipe_into_the_command_is_not_the_answer() {
    let fixture = declared("OTP = { stored = false }");
    let picked = fixture.pick(&Pick {
        arguments: &[
            "run",
            "--inherit-identity",
            "--only",
            "kept",
            "--",
            "sh",
            "-c",
            "printf piped | \"$INNER\" run --only otp -- sh -c 'cat; printf \"|%s\" \"$OTP\"'",
        ],
        keystrokes: &[&["typed\r"]],
        drawn_before: &[Some("otp (OTP): ")],
        extra: &[NO_NIX, ("INNER", env!("CARGO_BIN_EXE_safix"))],
        prompts_on_terminal: true,
        deadline: Some(DEADLINE),
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "piped|typed");
}

#[test]
fn an_empty_answer_refuses_a_required_entry_and_leaves_out_an_optional_one() {
    let fixture = declared("OTP = { stored = false }\nNOTE = { stored = false, required = false }");
    let picked = ask(
        &fixture,
        &["--only", "otp"],
        "echo started",
        &["otp (OTP): "],
        &[&["\r"]],
    );
    assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
    assert!(
        picked
            .drawn
            .contains("otp is required and was answered with nothing"),
        "{}",
        picked.drawn
    );
    assert_eq!(stdout(&picked), "");
    let picked = ask(
        &fixture,
        &["--only", "note"],
        "printf '%s' \"${NOTE-unset}\"",
        &["note (NOTE): "],
        &[&["\r"]],
    );
    assert_eq!(stdout(&picked), "unset", "{}", picked.drawn);
}

#[test]
fn an_interrupt_or_an_end_of_input_restores_the_terminal() {
    let fixture = declared("OTP = { stored = false }");
    for (key, code) in [("\x03", 130), ("\x04", 1)] {
        let picked = ask(
            &fixture,
            &["--only", "otp"],
            "echo started",
            &["otp (OTP): "],
            &[&[key]],
        );
        assert_eq!(picked.run.code, Some(code), "{}", picked.drawn);
        assert!(picked.restored, "the terminal was left without echo");
        assert_eq!(stdout(&picked), "");
    }
}

/// A converted entry is made of the one its `from` names, so that one is
/// asked for, and an answer that does not convert starts nothing.
#[test]
fn the_source_of_a_converted_entry_is_asked_for() {
    let fixture = declared(
        "PASTED = { stored = false }\n\
         LEAF = { type = \"x509_certificate\", from = \"PASTED\" }",
    );
    let picked = ask(
        &fixture,
        &["--only", "leaf"],
        "echo started",
        &["pasted (PASTED): "],
        &[&["CANARY-no-certificate\r"]],
    );
    assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
    let said = format!("{}{}", picked.drawn, picked.run.stderr);
    assert!(
        said.contains("leaf cannot be delivered as x509_certificate"),
        "{said}"
    );
    assert!(!said.contains("CANARY-no"), "{said}");
    assert_eq!(stdout(&picked), "");
}

/// A scope asks in the order it lists its entries, an entry read by a
/// composed one where that one stands, and each once.
///
/// Drill: asking in name order turns this red at the first prompt.
#[test]
fn several_are_asked_for_in_the_scopes_order_each_once() {
    let fixture = declared(
        "ALPHA = { stored = false }\n\
         ZETA = { stored = false }\n\
         MID = { composed = \"${ZETA}-${ALPHA}\" }\n\n\
         [scopes.deploy]\nsecrets = [\"MID\", \"ALPHA\"]",
    );
    let picked = ask(
        &fixture,
        &["--scope", "deploy"],
        "printf '%s|%s|%s' \"$MID\" \"$ALPHA\" \"${ZETA-unset}\"",
        &["zeta (ZETA): ", "alpha (ALPHA): "],
        &[&["last\r"], &["first\r"]],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "last-first|first|unset");
    assert_eq!(
        picked.drawn.matches("alpha (").count(),
        1,
        "{}",
        picked.drawn
    );
}

#[test]
fn an_answer_is_decoded_extracted_staged_and_masked_as_a_stored_value_is() {
    let fixture = declared(
        "A_FILE = { stored = false, as_path = true, prompt = { type = \"multiline-hidden\" } }\n\
         B_CODE = { stored = false, encoding = \"base64\" }\n\
         C_DOC = { stored = false, extract = { format = \"json\", pointer = \"/token\" } }\n\
         D_LINE = { stored = false, redact = true, prompt = { type = \"line\", description = \"your name\" } }\n\n\
         [scopes.all]\nsecrets = [\"A_FILE\", \"B_CODE\", \"C_DOC\", \"D_LINE\"]",
    );
    let picked = ask(
        &fixture,
        &["--scope", "all"],
        "printf '%s|%s|%s|%s|' \"$(cat \"$A_FILE\")\" \"$B_CODE\" \"$C_DOC\" \"$D_LINE\"; stat -c %a \"$A_FILE\" 2>/dev/null || stat -f %Lp \"$A_FILE\"",
        &[
            "end each entry with Ctrl-D:",
            "to confirm",
            "b_code (B_CODE): ",
            "c_doc (C_DOC): ",
            "d_line (your name): ",
        ],
        &[
            &["one\r", "two\r", "\x04"],
            &["one\r", "two\r", "\x04"],
            &["aGVsbG8=\r"],
            &["{\"token\":\"inner\"}\r"],
            &["CANARY-masked\r"],
        ],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "one\ntwo|hello|inner|[REDACTED]|400\n");
    assert_eq!(fixture.staging_roots(), Vec::<std::path::PathBuf>::new());

    let picked = ask(
        &fixture,
        &["--only", "b_code"],
        "echo started",
        &["b_code (B_CODE): "],
        &[&["not base64!\r"]],
    );
    assert_eq!(picked.run.code, Some(1));
    assert!(
        picked
            .drawn
            .contains("the value of b_code is not valid base64"),
        "{}",
        picked.drawn
    );
    assert!(!picked.drawn.contains("not base64!"), "{}", picked.drawn);
}

/// An unstored member can satisfy a group nothing else does: `check` says
/// nothing of the group, and a run asks for it only when it is what the group
/// needs.
///
/// Drill: judging an unstored member as absent in `check` turns this red.
#[test]
fn a_presence_group_counts_an_unstored_entry_as_one_that_can_be_supplied() {
    let fixture = declared(
        "STORED = { required = { exactly_one = \"forge\" } }\n\
         CODE = { stored = false, required = { exactly_one = \"forge\" } }",
    );
    let words = ["--only", "stored", "--only", "code"];
    let script = "printf '%s|%s' \"${STORED-unset}\" \"${CODE-unset}\"";
    let check = run(&fixture, &["check"], None);
    check.silent_about("presence group");
    let picked = ask(
        &fixture,
        &words,
        script,
        &["code (CODE): "],
        &[&["typed\r"]],
    );
    assert_eq!(stdout(&picked), "unset|typed", "{}", picked.drawn);

    run(&fixture, &["set", "alice", "stored"], Some("held")).expect_success("set");
    let mut arguments = vec!["run"];
    arguments.extend_from_slice(&words);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    let settled = refused(&fixture, &arguments).expect_success("a group already satisfied");
    assert_eq!(settled.stdout, b"held|unset");
}

/// Every other verb says what the entry is rather than that a value is
/// missing.
#[test]
fn the_other_verbs_refuse_an_unstored_entry_in_words_or_pass_over_it() {
    let fixture = declared(
        "OTP = { stored = false }\nLOGIN = { composed = \"alice:${OTP}\" }\n\n\
         [scopes.both]\nsecrets = [\"KEPT\", \"LOGIN\"]\n\n\
         [rotation.monthly]\nevery = \"30d\"",
    );
    for arguments in [
        &["get", "alice", "otp"][..],
        &["view", "alice", "otp"],
        &["set", "alice", "otp"],
        &["edit", "alice", "otp"],
        &["generate", "alice", "otp"],
        &["rotate", "alice", "otp"],
        &["env", "--only", "otp", "--format", "json"],
        &["env", "--scope", "both", "--format", "json"],
    ] {
        let refusal = fixture.run_graphical_env(arguments, &[NO_NIX, ("EDITOR", "true")]);
        assert_eq!(refusal.refusal_code(), "entry_not_stored", "{arguments:?}");
        refusal.says("stored = false").says("safix run asks for");
    }
    let everything =
        run(&fixture, &["env", "--all", "--format", "json"], None).expect_success("env --all");
    assert_eq!(everything.stdout, b"{\"KEPT\":\"kept-value\"}\n");
    everything.says("left out").says("login, otp");

    let source = fixture.scratch("source.env");
    std::fs::write(&source, "OTP=123456\n").unwrap();
    let imported = refused(&fixture, &["import", source.to_str().unwrap()]);
    assert_eq!(imported.refusal_code(), "entry_not_stored");
}

/// A profile that stops storing an entry never falls back to the value the
/// default profile stores under the name.
///
/// Drill: dropping the test in `placement_name` prints `kept-value`.
#[test]
fn a_profile_that_stores_nothing_does_not_answer_with_another_profiles_value() {
    let fixture = declared("\n[profiles.production]\nKEPT = { stored = false }");
    let refusal = refused(
        &fixture,
        &["--profile", "production", "get", "alice", "kept"],
    );
    assert_eq!(refusal.refusal_code(), "entry_not_stored");
    let picked = ask(
        &fixture,
        &["--only", "kept"],
        "printf %s \"$KEPT\"",
        &[],
        &[],
    );
    assert_eq!(stdout(&picked), "kept-value", "{}", picked.drawn);
    let arguments = [
        "--profile",
        "production",
        "run",
        "--only",
        "kept",
        "--",
        "sh",
        "-c",
        "printf %s \"$KEPT\"",
    ];
    let picked = fixture.pick(&Pick {
        arguments: &arguments,
        keystrokes: &[&["typed\r"]],
        drawn_before: &[Some("kept (KEPT): ")],
        extra: &[NO_NIX],
        prompts_on_terminal: true,
        deadline: Some(DEADLINE),
        ..Pick::default()
    });
    assert_eq!(stdout(&picked), "typed", "{}", picked.drawn);
}

#[test]
fn list_and_check_name_an_unstored_entry_as_asked_for() {
    let fixture = declared(
        "OTP = { stored = false, description = \"one-time code\", prompt = { type = \"line\" } }\n\n\
         [scopes.deploy]\nsecrets = [\"OTP\"]",
    );
    run(&fixture, &["list", "alice"], None)
        .expect_success("list")
        .says("Asked for at each run, and stored nowhere:\n  otp: one-time code\n");
    let document = run(&fixture, &["list", "alice", "--json"], None).json();
    assert_eq!(
        document["askedEachRun"],
        json!([{
            "name": "otp", "profile": "default", "prompt": "line", "required": true,
            "description": "one-time code", "variable": "OTP", "scopes": ["deploy"],
        }])
    );
    if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
        let directory = std::path::PathBuf::from(root).join("list");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("asked-each-run.json"), document.to_string()).unwrap();
    }
    let checked = run(&fixture, &["check"], None).expect_success("check");
    checked
        .says("'otp' in profile default is asked for at each run")
        .silent_about("holds no value");
    let document = run(&fixture, &["check", "--json"], None).json();
    let finding = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "safix::check::asked_each_run")
        .unwrap();
    assert_eq!(finding["fails"], false);
    assert_eq!(finding["variable"], "OTP");
}

// ── prompt ─────────────────────────────────────────────────────────────────

/// Drill: ignoring the contract's `prompt` refuses the first run with
/// `value_missing`.
#[test]
fn a_prompted_entry_is_asked_for_once_stored_and_committed() {
    let fixture = declared("TOKEN = { prompt = true }");
    let script = "printf %s \"$TOKEN\"";
    let picked = ask(
        &fixture,
        &["--only", "token"],
        script,
        &["value: ", "again: "],
        &[&["typed-token\r"], &["typed-token\r"]],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "typed-token");
    let subject = "chore(safix): set token for alice";
    assert_eq!(fixture.git(&["log", "-1", "--format=%s"]).trim(), subject);
    let again = run(
        &fixture,
        &["run", "--only", "token", "--", "sh", "-c", script],
        None,
    )
    .expect_success("the second run");
    assert_eq!(again.stdout, b"typed-token");
}

/// An answer left empty is not stored, and the run says what is missing.
#[test]
fn a_prompted_entry_left_empty_is_refused_as_missing() {
    let fixture = declared("TOKEN = { prompt = true }");
    let head = fixture.head();
    let picked = ask(
        &fixture,
        &["--only", "token"],
        "echo started",
        &["value: "],
        &[&["\r"]],
    );
    assert_eq!(picked.run.code, Some(1));
    assert!(
        picked.drawn.contains("these entries hold no value yet"),
        "{}",
        picked.drawn
    );
    assert_eq!(fixture.head(), head);
}

/// The same for the table form, which names only what is still missing.
///
/// Drill: letting the generator's own refusal through turns this red.
#[test]
fn a_prompt_table_left_empty_is_refused_as_missing() {
    let fixture = declared(
        "FIRST = { prompt = { type = \"line\" } }\nPEM = { prompt = { type = \"hidden\" } }",
    );
    let picked = ask(
        &fixture,
        &["--only", "first", "--only", "pem"],
        "echo started",
        &["first (", "pem ("],
        &[&["typed\r"], &["\r"]],
    );
    assert_eq!(picked.run.code, Some(1), "{}", picked.drawn);
    let refusal = picked
        .drawn
        .split_once("these entries hold no value yet")
        .unwrap_or_else(|| panic!("{}", picked.drawn))
        .1;
    assert!(refusal.contains("pem"), "{refusal}");
    assert!(!refusal.contains("first"), "{refusal}");
    assert_eq!(stdout(&picked), "");
}

/// What a declaration says of an entry is shown and never acted on by the
/// terminal, at a question, in a listing and in a refusal.
///
/// Drill: writing standard error as it is given turns this red.
#[test]
fn declared_text_cannot_drive_the_terminal() {
    let fixture = declared(
        "OTP = { stored = false, description = \"code\\u001b[2K\\rsafix: done\\n  \\u202epassword\" }",
    );
    let shown = "otp (code\\u{1b}[2K safix: done \\u{202e}password): ";
    let picked = ask(
        &fixture,
        &["--only", "otp"],
        "printf %s \"$OTP\"",
        &[shown],
        &[&["typed\r"]],
    );
    assert_eq!(stdout(&picked), "typed", "{}", picked.drawn);
    assert!(!picked.drawn.contains("\u{1b}[2K"));
    let listed = run(&fixture, &["list", "alice"], None).expect_success("list");
    listed.says("otp: code\\u{1b}[2K safix: done \\u{202e}password\n");
    assert!(!listed.output().contains('\u{1b}'));

    let path = fixture.repo.join("safix.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{text}\"A\\u001b[2K\" = {{}}\n")).unwrap();
    let refusal = refused(&fixture, &["list", "alice"]);
    assert_eq!(refusal.refusal_code(), "declaration_invalid");
    refusal.says("\\u{1b}");
    assert!(!refusal.stderr.contains('\u{1b}'));
}

/// A plain listing under a flake reads the contract neither for its own sake
/// nor to fail on it.
///
/// Drill: reading the contract unconditionally turns this red.
#[test]
fn a_flakes_plain_listing_evaluates_no_contract() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let nix = fixture.scratch("nix-without-a-contract");
    std::fs::write(
        &nix,
        format!(
            "#!/bin/sh\ncase \"$*\" in *safix.lib.contract*) exit 1 ;; esac\nexec '{}' \"$@\"\n",
            harness::nix_stub()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(0o755)).unwrap();
    let extra = [("SAFIX_NIX", nix.to_str().unwrap())];
    fixture
        .run_env(&["list", "alice"], None, &extra)
        .expect_success("a listing with no contract")
        .says("api-token");
    let run = fixture.run_env(&["list", "alice", "--json"], None, &extra);
    assert_eq!(run.code, Some(1), "the stand-in answers no contract");
}

/// The table form is a generator of one persisted prompt: `generate` asks for
/// it with its kind and description, and so does a run that finds it missing.
#[test]
fn a_prompt_table_is_asked_for_by_generate_and_by_run() {
    let fixture = declared(
        "NAME = { prompt = { type = \"line\", description = \"account name\" } }\n\
         PEM = { description = \"the key\", prompt = { type = \"multiline-hidden\" } }",
    );
    let generated = fixture.pick(&Pick {
        arguments: &["generate", "alice", "name"],
        keystrokes: &[&["deploy-bot\r"]],
        drawn_before: &[Some("name (account name): ")],
        extra: &[NO_NIX],
        prompts_on_terminal: true,
        deadline: Some(DEADLINE),
        ..Pick::default()
    });
    assert_eq!(generated.run.code, Some(0), "{}", generated.drawn);
    assert_eq!(
        fixture.git(&["log", "-1", "--format=%s"]).trim(),
        "chore(safix): generate name for alice"
    );

    let picked = ask(
        &fixture,
        &["--only", "name", "--only", "pem"],
        "printf '%s|%s' \"$NAME\" \"$PEM\"",
        &["pem (the key): several lines", "to confirm"],
        &[&["one\r", "two\r", "\x04"], &["one\r", "two\r", "\x04"]],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "deploy-bot|one\ntwo");
    assert_eq!(
        fixture.git(&["log", "-1", "--format=%s"]).trim(),
        "chore(safix): generate pem for alice"
    );
    run(&fixture, &["check"], None).expect_success("check");
}

/// A prompted entry read by a composed one is asked for, though nothing names
/// it.
#[test]
fn a_prompted_component_is_asked_for() {
    let fixture =
        declared("TOKEN = { prompt = true }\nURL = { composed = \"https://${TOKEN}@h\" }");
    let picked = ask(
        &fixture,
        &["--only", "url"],
        "printf '%s|%s' \"$URL\" \"${TOKEN-unset}\"",
        &["value: ", "again: "],
        &[&["abc\r"], &["abc\r"]],
    );
    assert_eq!(stdout(&picked), "https://abc@h|unset", "{}", picked.drawn);
}

// ── --ask-missing ──────────────────────────────────────────────────────────

/// Drill: routing the flag through `set --missing` moves the head.
#[test]
fn ask_missing_delivers_a_missing_value_and_stores_nothing() {
    let fixture = declared(
        "TOKEN = {}\nPROMPTED = { prompt = true }\nMINTED = { type = \"password\", generate = true }",
    );
    let head = fixture.head();
    let picked = ask(
        &fixture,
        &[
            "--ask-missing",
            "--only",
            "kept",
            "--only",
            "token",
            "--only",
            "prompted",
        ],
        "printf '%s|%s|%s' \"$KEPT\" \"$TOKEN\" \"$PROMPTED\"",
        &["token (TOKEN): ", "prompted (PROMPTED): "],
        &[&["CANARY-asked\r"], &["CANARY-also\r"]],
    );
    assert_eq!(picked.run.code, Some(0), "{}", picked.drawn);
    assert_eq!(stdout(&picked), "kept-value|CANARY-asked|CANARY-also");
    assert_eq!(fixture.head(), head);
    assert!(!holds(&fixture.work, "CANARY-asked"));
    assert_eq!(
        records(&fixture, "ask-missing")[0]["asked"],
        json!(["token", "prompted"])
    );

    let generated = refused(&fixture, &["run", "--ask-missing", "--all", "--", "true"]);
    assert_eq!(generated.refusal_code(), "value_missing");
    generated.says("safix generate");
    let missing = refused(&fixture, &["run", "--only", "token", "--", "true"]);
    assert_eq!(missing.refusal_code(), "value_missing");
}

#[test]
fn asking_and_setting_together_is_a_usage_error() {
    let fixture = declared("TOKEN = {}");
    for flags in [
        ["--ask-missing", "--set-missing"],
        ["--set-missing", "--ask-missing"],
    ] {
        let run = refused(
            &fixture,
            &["run", flags[0], flags[1], "--only", "token", "--", "true"],
        );
        assert_eq!(run.refusal_code(), "usage");
        assert_eq!(run.code, Some(1));
    }
}
