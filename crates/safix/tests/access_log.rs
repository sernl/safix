//! The access log and the reason requirement, through the binary.
//!
//! A record is written before a value is decrypted and never carries the value;
//! a coding agent is refused a value without `--reason`, and `SAFIX_REASON`
//! alone does not satisfy that; a repository can raise the requirement and
//! cannot lower it or touch the log; a log that cannot be written refuses the
//! read unless the user's own config says to warn; and the verbs that reveal
//! nothing write nothing.
//!
//! Every record a test reads is copied into `$SAFIX_JSON_CORPUS` when it is
//! set, so the schema check validates the records the binary actually wrote.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use harness::{ALICE_FILE, Fixture};
use serde_json::Value;

/// The value whose absence from the log is the claim.
const CANARY: &str = "CANARY-access-log-7f3a";

fn log_path(fixture: &Fixture) -> PathBuf {
    fixture.work.join(".local/state/safix/access.jsonl")
}

/// Every record of the fixture's log, each copied into the schema corpus.
fn records(fixture: &Fixture, label: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(log_path(fixture)).unwrap_or_default();
    let mut parsed = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let record: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("line {number} is not JSON ({error}): {line}"));
        if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
            let directory = PathBuf::from(root).join("access-log-record");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(format!("{label}-{number}.json")), line).unwrap();
        }
        parsed.push(record);
    }
    parsed
}

/// The user's own config, where the run will read it.
fn user_config(fixture: &Fixture, text: &str) {
    let directory = fixture.work.join(".config/safix");
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("config.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn with_value() -> Fixture {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token", "mail-password"]);
    fixture
        .set("alice", "mail-password", CANARY)
        .expect_success("seeding the canary");
    fixture
}

fn filtered(program: &str, arguments: &[&str], input: &str) -> String {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input.as_bytes()).unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

/// A read with a reason is one record, written with the reason and its source,
/// and neither the record nor `safix log` in either form carries the value, its
/// SHA-256 or its base64.
#[test]
fn a_read_is_recorded_without_its_value() {
    let fixture = with_value();
    let read = fixture
        .run(&[
            "get",
            "--reason",
            "rotating the mail relay",
            "alice",
            "mail-password",
        ])
        .expect_success("get with a reason");
    assert_eq!(read.stdout, CANARY.as_bytes());

    let records = records(&fixture, "a-read-is-recorded");
    assert_eq!(records.len(), 1, "one read is not one record: {records:?}");
    let record = &records[0];
    assert_eq!(record["schema"], "access-log-record/1");
    assert_eq!(record["verb"], "get");
    assert_eq!(record["mode"], "named");
    assert_eq!(record["holder"], "alice");
    assert_eq!(record["entry"], "mail-password");
    assert_eq!(record["outcome"], "allowed");
    assert_eq!(record["reason"], "rotating the mail relay");
    assert_eq!(record["reason_source"], "flag");
    assert_eq!(record["actor"]["agent"], Value::Null);

    let prose = fixture.run(&["log"]).expect_success("log");
    prose.says("mail-password").says("rotating the mail relay");
    let json = fixture.run(&["log", "--json"]).expect_success("log --json");
    assert_eq!(
        json.output(),
        std::fs::read_to_string(log_path(&fixture)).unwrap(),
        "log --json is not the stored lines"
    );

    let stored = std::fs::read_to_string(log_path(&fixture)).unwrap();
    let digest = filtered("sha256sum", &[], CANARY);
    let digest = digest.split_whitespace().next().unwrap();
    let encoded = filtered("base64", &["-w0"], CANARY);
    for haystack in [stored, prose.combined(), json.combined()] {
        for needle in [CANARY, digest, encoded.trim()] {
            assert!(
                !haystack.contains(needle),
                "the log carries {needle}:\n{haystack}"
            );
        }
    }
}

/// A coding agent is refused a value without a reason. The refusal is recorded
/// and nothing is decrypted; `SAFIX_REASON` is not taken in its place; the flag
/// is, and the record names the agent and the variable that showed it.
#[test]
fn an_agent_needs_the_flag() {
    let fixture = with_value();
    let refused = fixture.run_env(
        &["get", "alice", "mail-password"],
        None,
        &[("CLAUDECODE", "1")],
    );
    let refused = refused.expect_refusal("an agent's read without a reason");
    assert!(
        refused.stdout.is_empty(),
        "a refused read printed something"
    );
    refused.says("--reason").says("CLAUDECODE");

    let from_environment = fixture.run_env(
        &["get", "alice", "mail-password"],
        None,
        &[("CLAUDECODE", "1"), ("SAFIX_REASON", "because")],
    );
    let from_environment =
        from_environment.expect_refusal("an agent's read with SAFIX_REASON alone");
    assert!(
        from_environment.stdout.is_empty(),
        "a refused read printed something"
    );
    from_environment.says("SAFIX_REASON is not taken from an agent session");

    let allowed = fixture
        .run_env(
            &[
                "get",
                "--reason",
                "checking the relay",
                "alice",
                "mail-password",
            ],
            None,
            &[("CLAUDECODE", "1")],
        )
        .expect_success("an agent's read with --reason");
    assert_eq!(allowed.stdout, CANARY.as_bytes());

    let records = records(&fixture, "an-agent-needs-the-flag");
    let outcomes: Vec<(&str, &str)> = records
        .iter()
        .map(|record| {
            (
                record["outcome"].as_str().unwrap(),
                record["code"].as_str().unwrap_or("-"),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("refused", "safix::reason_required"),
            ("refused", "safix::reason_required"),
            ("allowed", "-"),
        ]
    );
    assert_eq!(records[1]["reason_source"], "environment");
    assert_eq!(records[2]["actor"]["agent"], "claude-code");
    assert_eq!(records[2]["actor"]["agent_variable"], "CLAUDECODE");
}

/// A repository can require a reason of every caller, and the user's own
/// config cannot lower that.
#[test]
fn a_repository_raises_the_requirement_and_the_user_cannot_lower_it() {
    let fixture = with_value();
    user_config(&fixture, "[reason]\nrequire = \"never\"\n");
    let always = [("SAFIX_FIXTURE_REQUIRE_REASON", "always")];
    let refused = fixture
        .run_env(&["get", "alice", "mail-password"], None, &always)
        .expect_refusal("a read without a reason the repository requires");
    assert!(
        refused.stdout.is_empty(),
        "a refused read printed something"
    );
    refused.says("flake.safix.requireReason");

    fixture
        .run_env(
            &["get", "--reason", "audit", "alice", "mail-password"],
            None,
            &always,
        )
        .expect_success("a read with the reason the repository requires");
}

/// A config the repository could have written is not trusted: one inside the
/// working tree is refused before anything is decrypted, so a checked-in file
/// cannot turn the log off.
#[test]
fn a_repository_cannot_turn_the_log_off() {
    let fixture = with_value();
    let planted = fixture.repo.join(".config");
    std::fs::create_dir_all(planted.join("safix")).unwrap();
    std::fs::write(
        planted.join("safix/config.toml"),
        "[access_log]\nenabled = false\n",
    )
    .unwrap();
    let refused = fixture
        .run_env(
            &["get", "alice", "mail-password"],
            None,
            &[("XDG_CONFIG_HOME", planted.to_str().unwrap())],
        )
        .expect_refusal("a read under a config inside the repository");
    assert!(
        refused.stdout.is_empty(),
        "a refused read printed something"
    );
    refused.says("inside the repository");
}

/// A log that cannot be written refuses the read before anything is
/// decrypted; the user's own `on_failure = "warn"` lets it through with a
/// warning instead.
#[test]
fn an_unwritable_log_refuses_unless_the_user_says_warn() {
    let fixture = with_value();
    let blocker = fixture.work.join("blocker");
    std::fs::write(&blocker, "a file where a directory must be").unwrap();
    let path = blocker.join("access.jsonl");
    user_config(
        &fixture,
        &format!("[access_log]\npath = \"{}\"\n", path.display()),
    );
    let refused = fixture
        .run(&["get", "alice", "mail-password"])
        .expect_refusal("a read whose record cannot be written");
    assert!(
        refused.stdout.is_empty(),
        "the value was printed without a record"
    );
    refused.says(path.to_str().unwrap());

    user_config(
        &fixture,
        &format!(
            "[access_log]\npath = \"{}\"\non_failure = \"warn\"\n",
            path.display()
        ),
    );
    let warned = fixture
        .run(&["get", "alice", "mail-password"])
        .expect_success("a read whose user said warn");
    assert_eq!(warned.stdout, CANARY.as_bytes());
    assert!(
        !warned.stderr.is_empty(),
        "the unrecorded read was not mentioned"
    );
}

/// The first record ever written says where the log is, once.
#[test]
fn the_first_record_names_the_log_once() {
    let fixture = with_value();
    std::fs::remove_file(log_path(&fixture)).unwrap();
    let nothing = fixture.run(&["log"]).expect_success("log of nothing");
    nothing.says("nothing has been recorded");

    let first = fixture
        .run(&["get", "alice", "mail-password"])
        .expect_success("the first read");
    first.says(log_path(&fixture).to_str().unwrap());
    let second = fixture
        .run(&["get", "alice", "mail-password"])
        .expect_success("the second read");
    assert!(
        second.stderr.is_empty(),
        "the note was repeated: {}",
        second.stderr
    );
    assert_eq!(records(&fixture, "the-first-record").len(), 2);
}

/// A line that is not a record is reported by number and fails the run; the
/// records around it are still printed.
#[test]
fn an_unreadable_line_is_reported_by_number() {
    let fixture = with_value();
    fixture
        .run(&["get", "--reason", "before", "alice", "mail-password"])
        .expect_success("a read before the damage");
    let mut text = std::fs::read_to_string(log_path(&fixture)).unwrap();
    text.push_str("{\"torn\n");
    std::fs::write(log_path(&fixture), text).unwrap();
    let run = fixture.run(&["log"]);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says(":2 is not a record").says("before");
}

/// `identity backup` reads a private identity, so it is held to the same
/// requirement and recorded before it reads anything.
#[test]
fn an_identity_backup_is_recorded_first() {
    let fixture = Fixture::new();
    let destination = fixture.scratch("backup.sops");
    let refused = fixture
        .command(&["identity", "backup", "age"])
        .arg(&destination)
        .args([
            "--recipient",
            "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq",
        ])
        .env("CLAUDECODE", "1")
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "an agent's backup without a reason ran"
    );
    assert!(!destination.exists());
    let records = records(&fixture, "an-identity-backup");
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["verb"], "identity-backup");
    assert_eq!(records[0]["entry"], "age-identity");
    assert_eq!(records[0]["code"], "safix::reason_required");
}

/// The verbs that reveal no value to the caller write no record.
#[test]
fn verbs_that_reveal_nothing_record_nothing() {
    let fixture = with_value();
    for arguments in [
        &["list", "alice"][..],
        &["check", "alice"][..],
        &["log"][..],
        &["schema", "access-log-record"][..],
    ] {
        let _ = fixture.run(arguments);
    }
    assert_eq!(
        std::fs::read_to_string(log_path(&fixture)).unwrap(),
        "",
        "a verb that reveals nothing wrote a record"
    );
}

/// `view` by name, a preview the cursor rests on, the value chosen in the
/// picker, and `edit` each write their record, and none carries the value.
#[test]
fn every_reading_verb_records_without_the_value() {
    let fixture = with_value();
    fixture
        .run(&["view", "--reason", "named", "alice", "mail-password"])
        .expect_success("view by name");
    let picked = fixture.pick(&harness::Pick {
        arguments: &["view", "--reason", "picked", "alice"],
        keystrokes: &[&[], &["mail"], &["\r"]],
        // The query goes once a row is drawn, and the choice once the preview
        // of what it narrowed to is drawn, so a starved run still rests.
        drawn_before: &[None, Some("mail-password"), Some(CANARY)],
        ..harness::Pick::default()
    });
    assert!(
        picked.run.succeeded(),
        "choosing was refused\n{}",
        picked.drawn
    );
    let editor = fixture.scratch("leave");
    std::fs::write(&editor, "#!/bin/sh\ntrue\n").unwrap();
    let editor = format!("/bin/sh {}", editor.display());
    fixture
        .run_env(
            &["edit", "--reason", "edited", "alice", "mail-password"],
            None,
            &[("EDITOR", &editor)],
        )
        .expect_success("edit that changes nothing");

    let mut seen: Vec<(String, String, String)> = Vec::new();
    let mut stored = String::new();
    for log in [
        log_path(&fixture),
        fixture.work.join("state/safix/access.jsonl"),
    ] {
        stored.push_str(&std::fs::read_to_string(&log).unwrap());
    }
    for (number, line) in stored.lines().enumerate() {
        if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
            let directory = PathBuf::from(root).join("access-log-record");
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                directory.join(format!("every-reading-verb-{number}.json")),
                line,
            )
            .unwrap();
        }
        let record: Value = serde_json::from_str(line).unwrap();
        if record["entry"] == "mail-password" {
            seen.push((
                record["verb"].as_str().unwrap().to_owned(),
                record["mode"].as_str().unwrap().to_owned(),
                record["reason"].as_str().unwrap().to_owned(),
            ));
        }
    }
    for expected in [
        ("view", "named", "named"),
        ("view", "preview", "picked"),
        ("view", "chosen", "picked"),
        ("edit", "named", "edited"),
    ] {
        let expected = (
            expected.0.to_owned(),
            expected.1.to_owned(),
            expected.2.to_owned(),
        );
        assert!(
            seen.contains(&expected),
            "no {expected:?} record in {seen:?}"
        );
    }
    let encoded = filtered("base64", &["-w0"], CANARY);
    for needle in [CANARY, encoded.trim()] {
        assert!(
            !stored.contains(needle),
            "the log carries {needle}:\n{stored}"
        );
    }
}

/// A log the user's own config enables and places outside the repository, at
/// a level the user raised, holds against everything a repository controls:
/// its declared level, its state directory, environment variables a reader
/// might guess at, and the declaration file, which has no field to try.
#[test]
fn a_repository_cannot_disable_a_user_enabled_log() {
    let fixture = with_value();
    let configured = fixture.work.join("elsewhere/access.jsonl");
    user_config(
        &fixture,
        &format!(
            "[access_log]\nenabled = true\npath = \"{}\"\n[reason]\nrequire = \"always\"\n",
            configured.display()
        ),
    );
    let planted = fixture.repo.join(".state");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o500)).unwrap();
    let repo_path = fixture.repo.join("log.jsonl");
    let environment = [
        ("SAFIX_FIXTURE_REQUIRE_REASON", "never"),
        ("XDG_STATE_HOME", planted.to_str().unwrap()),
        ("SAFIX_ACCESS_LOG", "off"),
        ("SAFIX_AUDIT", "0"),
        ("SAFIX_LOG_PATH", repo_path.to_str().unwrap()),
    ];
    let before = fixture.git(&["status", "--porcelain", "--ignored"]);

    let refused = fixture
        .run_env(&["get", "alice", "mail-password"], None, &environment)
        .expect_refusal("a read without the reason the user requires");
    assert!(
        refused.stdout.is_empty(),
        "a refused read printed something"
    );
    let allowed = fixture
        .run_env(
            &["get", "--reason", "drill", "alice", "mail-password"],
            None,
            &environment,
        )
        .expect_success("a read with a reason");
    assert_eq!(allowed.stdout, CANARY.as_bytes());

    let stored = std::fs::read_to_string(&configured).unwrap();
    let outcomes: Vec<(String, Value)> = stored
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            (
                record["outcome"].as_str().unwrap().to_owned(),
                record["reason"].clone(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("refused".to_owned(), Value::Null),
            ("allowed".to_owned(), Value::from("drill")),
        ],
        "the records are not at the configured path:\n{stored}"
    );
    assert_eq!(
        std::fs::read_dir(&planted).unwrap().count(),
        0,
        "a record was written to the repository's state directory"
    );
    assert!(
        !repo_path.exists(),
        "a record was written where SAFIX_LOG_PATH points"
    );
    assert_eq!(
        fixture.git(&["status", "--porcelain", "--ignored"]),
        before,
        "the run wrote inside the repository"
    );

    // The declaration file accepts `require_reason = false`, which lowers
    // nothing, and has no field that touches the log.
    let declared = fixture.work.join("declared/safix.toml");
    std::fs::create_dir_all(declared.parent().unwrap()).unwrap();
    std::fs::write(
        &declared,
        "[project]\nname = \"fixture\"\nrevision = \"1.0\"\nrequire_reason = false\n\n\
         [access_log]\nenabled = false\n\n[profiles.default]\n\
         API_TOKEN = { description = \"The API token\" }\n",
    )
    .unwrap();
    fixture
        .run(&["--entry", declared.to_str().unwrap(), "list"])
        .expect_refusal("a declaration file carrying [access_log]")
        .says("`access_log` is not a field safix reads here");
}
