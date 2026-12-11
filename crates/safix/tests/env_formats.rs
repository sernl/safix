//! `safix env`: the four formats, and what each refuses before printing.
//!
//! Every repository here declares in `safix.toml`, so no nix is run.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::{BufRead as _, Read as _};
use std::process::Stdio;

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring alice and the given `[profiles.default]` lines; the
/// policy is written and everything is committed.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         {entries}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
    run(&fixture, &["fix", "--yes"], &[]).expect_success("fix writes the policy");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    fixture
}

/// Two entries holding `first` and `second`.
fn two(first: &str, second: &str) -> Fixture {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }",
    );
    fixture
        .run_env(&["set", "alice", "api_token"], Some(first), &[NO_NIX])
        .expect_success("set");
    fixture
        .run_env(&["set", "alice", "db_password"], Some(second), &[NO_NIX])
        .expect_success("set");
    fixture
}

/// A run whose refusal carries its code.
fn refused(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_graphical_env(arguments, &[NO_NIX])
}

fn run(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) -> Run {
    let mut environment = vec![NO_NIX];
    environment.extend_from_slice(extra);
    fixture.run_env(arguments, None, &environment)
}

#[test]
fn json_prints_one_object_of_variables() {
    let fixture = two("token \"one\"", "p\u{e9}ss");
    let printed = run(&fixture, &["env", "--all", "--format", "json"], &[])
        .expect_success("env --format json");
    // Parsed here rather than through `Run::json`, which files every document
    // under the report schema it names: this one is values, and names none.
    let document: serde_json::Value =
        serde_json::from_str(&printed.output()).expect("env --format json prints JSON");
    assert_eq!(
        document,
        serde_json::json!({ "API_TOKEN": "token \"one\"", "DB_PASSWORD": "p\u{e9}ss" })
    );
}

#[test]
fn shell_output_evaluates_to_the_values() {
    let fixture = two("it's $HOME", "line\nbreak");
    let printed = run(&fixture, &["env", "--all", "--format", "shell"], &[])
        .expect_success("env --format shell");
    let script = [
        printed.stdout.as_slice(),
        b"printf '%s|%s' \"$API_TOKEN\" \"$DB_PASSWORD\"",
    ]
    .concat();
    let evaluated = std::process::Command::new("sh")
        .arg("-c")
        .arg(String::from_utf8(script).unwrap())
        .output()
        .unwrap();
    assert_eq!(evaluated.stdout, b"it's $HOME|line\nbreak");
}

#[test]
fn dotenv_refuses_a_value_it_cannot_spell_and_prints_nothing() {
    let fixture = two("plain", "it's");
    let refused = refused(&fixture, &["env", "--all", "--format", "dotenv"])
        .expect_refusal("a quote in a dotenv value");
    assert_eq!(refused.refusal_code(), "value_not_representable");
    refused.says("db_password");
    assert!(!refused.stderr.contains("it's"));
    assert_eq!(refused.stdout, Vec::<u8>::new());

    let printed = run(
        &fixture,
        &["env", "--only", "api_token", "--format", "dotenv"],
        &[],
    )
    .expect_success("a value dotenv can spell");
    assert_eq!(printed.stdout, b"API_TOKEN='plain'\n");
}

#[test]
fn gha_masks_before_it_appends() {
    let fixture = two("first-canary", "two\nlines");
    let runner = fixture.repo.join("../github-env");
    std::fs::write(&runner, "").unwrap();
    let runner_text = runner.to_str().unwrap();
    let printed = run(
        &fixture,
        &["env", "--all", "--format", "gha"],
        &[("GITHUB_ENV", runner_text)],
    )
    .expect_success("env --format gha");
    assert_eq!(
        String::from_utf8(printed.stdout.clone()).unwrap(),
        "::add-mask::first-canary\n::add-mask::two\n::add-mask::lines\n"
    );
    let appended = std::fs::read_to_string(&runner).unwrap();
    assert!(appended.starts_with("API_TOKEN<<SAFIX_EOF_"));
    assert!(appended.contains("\nfirst-canary\n"));
    assert!(appended.contains("\ntwo\nlines\n"));

    let unset = fixture
        .run_graphical_env(
            &["env", "--all", "--format", "gha"],
            &[NO_NIX, ("GITHUB_ENV", "")],
        )
        .expect_refusal("GITHUB_ENV unset");
    assert_eq!(unset.refusal_code(), "github_env_unset");
}

#[test]
fn a_file_shaped_entry_is_refused() {
    let fixture = declared("TLS_KEY = { held_by = \"alice\", as_path = true }");
    fixture
        .run_env(&["set", "alice", "tls_key"], Some("key-canary"), &[NO_NIX])
        .expect_success("set");
    let refused = refused(&fixture, &["env", "--all", "--format", "json"])
        .expect_refusal("a file-shaped entry");
    assert_eq!(refused.refusal_code(), "path_not_deliverable");
    refused.silent_about("key-canary");
}

// Drill: deleting the terminal test in `env_command` turns this test red with
// the values written to the terminal.
#[test]
fn a_terminal_is_refused() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let fixture = two("token-canary-5", "password-canary-6");
    let runner = fixture.scratch("github-env");
    std::fs::write(&runner, "").unwrap();
    for format in ["shell", "dotenv", "json", "gha"] {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::new(name.to_str().unwrap()))
            .unwrap();
        let output = fixture
            .command(&["env", "--all", "--format", format])
            .env("SAFIX_NIX", NO_NIX.1)
            .env("GITHUB_ENV", &runner)
            .stdin(Stdio::null())
            .stdout(Stdio::from(slave))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "--format {format} printed to a terminal"
        );
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.contains("--allow-terminal"),
            "--format {format}: {said}"
        );
        let mut terminal = std::fs::File::from(master);
        rustix::fs::fcntl_setfl(&terminal, rustix::fs::OFlags::NONBLOCK).unwrap();
        let mut shown = Vec::new();
        let _ = terminal.read_to_end(&mut shown);
        let shown = String::from_utf8_lossy(&shown);
        assert!(
            !shown.contains("canary"),
            "--format {format} wrote {shown:?} to the terminal"
        );
    }
    assert_eq!(std::fs::read_to_string(&runner).unwrap(), "");
}

// Drill: appending to the runner's file before printing the masks turns this
// test red: the masks never arrive while the append waits for its reader.
#[test]
fn gha_masks_every_line_before_appending() {
    let fixture = two("first-canary", "two\nlines");
    let runner = fixture.scratch("github-env-fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&runner)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo failed");
    let mut safix = fixture
        .command(&["env", "--all", "--format", "gha"])
        .env("SAFIX_NIX", NO_NIX.1)
        .env("GITHUB_ENV", &runner)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = safix.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = std::io::BufReader::new(stdout).lines();
        let masks: Vec<String> = (0..3).filter_map(|_| lines.next()?.ok()).collect();
        let _ = sender.send(masks);
    });
    // The append opens the FIFO, which blocks until a reader opens it, and no
    // reader does until the masks have arrived.
    let masks = receiver.recv_timeout(std::time::Duration::from_secs(20));
    let appended = std::thread::spawn({
        let runner = runner.clone();
        move || std::fs::read_to_string(runner).unwrap()
    })
    .join()
    .unwrap();
    let status = safix.wait().unwrap();
    let masks = masks.expect("no mask arrived before the append");
    assert_eq!(
        masks,
        [
            "::add-mask::first-canary",
            "::add-mask::two",
            "::add-mask::lines"
        ]
    );
    assert!(status.success());
    assert!(appended.contains("\nfirst-canary\n"));
}

#[test]
fn env_is_identical_under_entry() {
    let fixture = two("token-canary-7", "password-canary-8");
    let found = run(&fixture, &["env", "--all", "--format", "json"], &[])
        .expect_success("the discovered declaration file");
    let named = run(
        &fixture,
        &["--entry", "safix.toml", "env", "--all", "--format", "json"],
        &[],
    )
    .expect_success("the declaration file named by --entry");
    assert_eq!(found.stdout, named.stdout);
}

#[test]
fn a_composed_values_component_is_masked() {
    let fixture = declared(
        "DB_PASSWORD = { held_by = \"alice\" }\n\
         DATABASE_URL = { composed = \"postgres://app:${DB_PASSWORD}@db/app\" }",
    );
    fixture
        .run_env(
            &["set", "alice", "db_password"],
            Some("component-canary"),
            &[NO_NIX],
        )
        .expect_success("set");
    let runner = fixture.scratch("github-env");
    std::fs::write(&runner, "").unwrap();
    let printed = run(
        &fixture,
        &["env", "--only", "database_url", "--format", "gha"],
        &[("GITHUB_ENV", runner.to_str().unwrap())],
    )
    .expect_success("env --format gha");
    let masks = String::from_utf8(printed.stdout.clone()).unwrap();
    assert!(
        masks
            .lines()
            .any(|line| line == "::add-mask::component-canary"),
        "the component is not masked on its own:\n{masks}"
    );
    assert!(
        masks
            .lines()
            .any(|line| line == "::add-mask::postgres://app:component-canary@db/app")
    );
    let appended = std::fs::read_to_string(&runner).unwrap();
    assert!(appended.starts_with("DATABASE_URL<<"));
    assert!(
        !appended.contains("DB_PASSWORD"),
        "the component was delivered"
    );
}
