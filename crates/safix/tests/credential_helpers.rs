//! `safix credential`: AWS `credential_process`, Cargo's credential provider
//! protocol and Terraform's credentials helper, answered through the binary
//! from entries declared in `safix.toml`.
//!
//! The answers are held to the protocols' documented shapes: AWS's
//! `credential_process` version 1 JSON, Cargo's newline-delimited JSON v1
//! (the hello, `get`, `not-found`, `operation-not-supported`), and Terraform's
//! `get`/`store`/`forget` with `{"token":…}` or `{}`. None of the three tools is
//! run here; each test plays the tool's side of its protocol.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::Write as _;
use std::process::Stdio;

use harness::{Fixture, Run};
use serde_json::{Value, json};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring alice and `entries`, with the policy written and
/// everything committed.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
         [users.alice]\nrecipient = \"{alice}\"\n\n\
         [profiles.default]\n{entries}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

fn set(fixture: &Fixture, entry: &str, value: &str) {
    run(fixture, &["set", "alice", entry], Some(value)).expect_success("set");
}

/// The repository every test reads: AWS keys and a session token, a crates.io
/// token, a Terraform Cloud token, and an entry that holds no value and is
/// required, which no credential command may judge or decrypt.
fn tools() -> Fixture {
    let fixture = declared(
        "AWS_ACCESS_KEY_ID = {}\n\
         AWS_SECRET_ACCESS_KEY = {}\n\
         AWS_SESSION_TOKEN = {}\n\
         CARGO_REGISTRY_TOKEN = {}\n\
         terraform-cloud = { variable = \"TF_TOKEN_app_terraform_io\" }\n\
         UNSET = {}\n\
         \n\
         [scopes.tools]\n\
         secrets = [\"AWS_ACCESS_KEY_ID\", \"AWS_SECRET_ACCESS_KEY\", \"AWS_SESSION_TOKEN\", \
         \"CARGO_REGISTRY_TOKEN\", \"terraform-cloud\", \"UNSET\"]",
    );
    set(&fixture, "aws_access_key_id", "AKIAEXAMPLE");
    set(&fixture, "aws_secret_access_key", "secret/\"key\"");
    set(&fixture, "aws_session_token", "session-token-1");
    set(&fixture, "cargo_registry_token", "cio-token-2");
    set(&fixture, "terraform-cloud", "tf-token-3");
    fixture
}

/// The access log's records.
fn records(fixture: &Fixture) -> Vec<Value> {
    std::fs::read_to_string(fixture.work.join(".local/state/safix/access.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// `command` with the fixture's environment and working directory, started
/// as `program`, with `input` on standard input.
fn played(
    fixture: &Fixture,
    program: impl AsRef<std::ffi::OsStr>,
    words: &[&str],
    input: &str,
) -> Run {
    let inner = fixture.command(words);
    let mut command = harness::confined(program);
    command.args(inner.get_args());
    for (variable, value) in inner.get_envs() {
        match value {
            Some(value) => command.env(variable, value),
            None => command.env_remove(variable),
        };
    }
    command
        .current_dir(inner.get_current_dir().unwrap())
        .env(NO_NIX.0, NO_NIX.1)
        .env_remove("SAFIX_ERROR_FORMAT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    Run {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn lines(run: &Run) -> Vec<Value> {
    String::from_utf8(run.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

// Drill: answering from every selected entry instead of the AWS variables
// alone turns this test red on the unset entry's refusal.
#[test]
fn aws_prints_credential_process_json_from_the_aws_variables_alone() {
    let fixture = tools();
    let answered = run(&fixture, &["credential", "aws", "--scope", "tools"], None)
        .expect_success("credential aws");
    let parsed: Value = serde_json::from_slice(&answered.stdout).unwrap();
    assert_eq!(
        parsed,
        json!({
            "Version": 1,
            "AccessKeyId": "AKIAEXAMPLE",
            "SecretAccessKey": "secret/\"key\"",
            "SessionToken": "session-token-1",
        })
    );
    let last = records(&fixture).pop().unwrap();
    assert_eq!(last["verb"], "credential");
    assert_eq!(last["command"], "aws");
    assert_eq!(
        last["entries"],
        json!([
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token"
        ])
    );
    assert!(!last.to_string().contains("AKIAEXAMPLE"));
}

#[test]
fn aws_without_its_variables_is_refused() {
    let fixture = tools();
    let refused = fixture
        .run_graphical_env(
            &["credential", "aws", "--only", "cargo_registry_token"],
            &[NO_NIX],
        )
        .expect_refusal("no AWS variables");
    assert_eq!(refused.refusal_code(), "credential_variable_missing");
    assert_eq!(String::from_utf8_lossy(&refused.stdout), "");
}

/// A credential written to a terminal would sit in its scrollback; the
/// command refuses before anything is decrypted.
#[test]
#[cfg(target_os = "linux")]
fn a_terminal_on_standard_output_is_refused_before_decrypting() {
    use rustix::pty::ptsname;

    let fixture = tools();
    let master = harness::terminal_master();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = std::fs::OpenOptions::new()
        .write(true)
        .open(std::ffi::OsStr::new(name.to_str().unwrap()))
        .unwrap();
    let before = records(&fixture).len();
    let mut command = fixture.command(&["credential", "aws", "--scope", "tools"]);
    let output = command
        .env(NO_NIX.0, NO_NIX.1)
        .env_remove("SAFIX_ERROR_FORMAT")
        .stdin(Stdio::null())
        .stdout(Stdio::from(terminal))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("safix::credential_to_terminal"), "{stderr}");
    assert_eq!(records(&fixture).len(), before, "an access was recorded");
}

/// Cargo's side of one provider session, as `cargo` starts it: the program
/// with `--cargo-plugin` alone, and the configured words in the request.
fn cargo_session(fixture: &Fixture, requests: &[Value]) -> Vec<Value> {
    let input: String = requests
        .iter()
        .flat_map(|request| [request.to_string(), "\n".to_owned()])
        .collect();
    let session = played(fixture, harness::safix(), &["--cargo-plugin"], &input);
    assert_eq!(session.code, Some(0), "{}", session.stderr);
    lines(&session)
}

fn get(index: &str, name: Option<&str>, args: &[&str]) -> Value {
    let mut registry = json!({ "index-url": index });
    if let Some(name) = name {
        registry["name"] = json!(name);
    }
    json!({ "v": 1, "kind": "get", "operation": "read", "registry": registry, "args": args })
}

// Drill: answering `get` for every registry with CARGO_REGISTRY_TOKEN turns
// this test red on the named registry's answer.
#[test]
fn cargo_plugin_answers_get_by_registry_and_declines_login() {
    let fixture = tools();
    let answers = cargo_session(
        &fixture,
        &[get(
            "sparse+https://index.crates.io/",
            Some("crates-io"),
            &["--scope", "tools", "--reason", "publishing"],
        )],
    );
    assert_eq!(
        answers,
        [
            json!({ "v": [1] }),
            json!({ "Ok": {
                "kind": "get",
                "token": "cio-token-2",
                "cache": "session",
                "operation_independent": true,
            }}),
        ]
    );
    let last = records(&fixture).pop().unwrap();
    assert_eq!(last["command"], "cargo");
    assert_eq!(last["reason"], "publishing");
    assert_eq!(last["entries"], json!(["cargo_registry_token"]));

    let other = cargo_session(
        &fixture,
        &[get(
            "sparse+https://registry.example/index/",
            Some("example"),
            &["--scope", "tools"],
        )],
    );
    assert_eq!(other[1], json!({ "Err": { "kind": "not-found" } }));

    let login = cargo_session(
        &fixture,
        &[json!({
            "v": 1,
            "kind": "login",
            "registry": { "index-url": "sparse+https://index.crates.io/", "name": "crates-io" },
            "token": "typed-into-cargo-login",
            "args": ["--scope", "tools"],
        })],
    );
    assert_eq!(
        login[1],
        json!({ "Err": { "kind": "operation-not-supported" } })
    );
}

#[test]
fn cargo_reports_a_refusal_as_its_other_failure() {
    let fixture = tools();
    let answers = cargo_session(
        &fixture,
        &[get(
            "sparse+https://index.crates.io/",
            Some("crates-io"),
            &["--scope", "nonesuch"],
        )],
    );
    assert_eq!(answers[1]["Err"]["kind"], "other");
    let message = answers[1]["Err"]["message"].as_str().unwrap();
    assert!(message.starts_with("safix::unknown_scope"), "{message}");
}

/// An `intermediary` entry is only an input to other entries: no credential
/// command answers from one, and a scope naming one is refused by name.
// Drill: selecting every deliverable entry in `deliver::resolve` turns this
// red on the first answer.
#[test]
fn no_credential_command_answers_from_an_intermediary() {
    let fixture = declared(
        "CARGO_REGISTRY_TOKEN = { intermediary = true }\n\
         \n\
         [scopes.tools]\n\
         secrets = [\"CARGO_REGISTRY_TOKEN\"]",
    );
    set(&fixture, "cargo_registry_token", "cio-token-2");
    let ask = |words: &[&str]| {
        cargo_session(
            &fixture,
            &[get(
                "sparse+https://index.crates.io/",
                Some("crates-io"),
                words,
            )],
        )
    };
    let everything = ask(&["--all"]);
    assert_eq!(
        everything[1],
        json!({ "Err": { "kind": "not-found" } }),
        "`--all` passes over an intermediary"
    );
    let scoped = ask(&["--scope", "tools"]);
    let message = scoped[1]["Err"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("safix::intermediary_not_delivered"),
        "{message}"
    );
}

#[test]
fn credential_cargo_takes_its_words_from_the_command_line() {
    let fixture = tools();
    let request = get("https://github.com/rust-lang/crates.io-index", None, &[]);
    let session = played(
        &fixture,
        harness::safix(),
        &["credential", "cargo", "--only", "cargo_registry_token"],
        &format!("{request}\n"),
    );
    assert_eq!(session.code, Some(0), "{}", session.stderr);
    assert_eq!(lines(&session)[1]["Ok"]["token"], "cio-token-2");
}

/// Terraform starts its helper by name; a link of that name to safix is one.
fn terraform_helper(fixture: &Fixture) -> std::path::PathBuf {
    let directory = fixture.scratch_dir("plugins");
    let link = directory.join("terraform-credentials-safix");
    std::os::unix::fs::symlink(harness::safix(), &link).unwrap();
    link
}

// Drill: dropping the `invoked_as` check in `main` turns this test red on the
// link's usage refusal.
#[test]
fn terraform_helper_answers_get_and_refuses_store() {
    let fixture = tools();
    let helper = terraform_helper(&fixture);
    let token = played(
        &fixture,
        &helper,
        &["--scope", "tools", "get", "app.terraform.io"],
        "",
    );
    assert_eq!(token.code, Some(0), "{}", token.stderr);
    assert_eq!(lines(&token), [json!({ "token": "tf-token-3" })]);

    let absent = played(
        &fixture,
        &helper,
        &["--scope", "tools", "get", "registry.example"],
        "",
    );
    assert_eq!(absent.code, Some(0), "{}", absent.stderr);
    assert_eq!(lines(&absent), [json!({})]);

    let stored = played(
        &fixture,
        &helper,
        &["--scope", "tools", "store", "app.terraform.io"],
        "{\"token\":\"typed-into-terraform-login\"}",
    );
    assert_eq!(stored.code, Some(1));
    assert!(
        stored.stderr.contains("safix::credential_write_refused"),
        "{}",
        stored.stderr
    );
    assert_eq!(String::from_utf8_lossy(&stored.stdout), "");
}

/// A stand-in for a registry's sparse index and web API on loopback: it
/// answers `config.json` and an owners listing, and keeps the `Authorization`
/// header the listing arrived with, until it is sent `/quit`.
fn registry_stand_in() -> (u16, std::thread::JoinHandle<Option<String>>) {
    use std::io::Read as _;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = std::thread::spawn(move || {
        let mut authorization = None;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap();
                assert_ne!(read, 0, "a request ended before its headers");
                request.extend_from_slice(buffer.get(..read).unwrap());
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let path = text
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let body = if path == "/quit" {
                break;
            } else if path == "/config.json" {
                format!(
                    "{{\"dl\":\"http://127.0.0.1:{port}/dl\",\"api\":\"http://127.0.0.1:{port}\"}}"
                )
            } else if path.ends_with("/owners") {
                authorization = text
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("authorization: ")
                            .or_else(|| line.strip_prefix("Authorization: "))
                    })
                    .map(str::to_owned);
                "{\"users\":[{\"id\":1,\"login\":\"alice-owner\",\"name\":null}]}".to_owned()
            } else {
                String::new()
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        authorization
    });
    (port, serving)
}

// The one test here that runs the tool itself: the `cargo` building this
// suite, with safix configured as the credential provider of a registry whose
// index and API are a stand-in on loopback. Cargo asks the provider for the
// token before it calls the API, so the header the stand-in receives is the
// token the provider answered.
#[test]
fn cargo_itself_gets_a_registry_token_from_safix() {
    let fixture = declared("CARGO_REGISTRIES_LOCAL_TOKEN = {}");
    set(
        &fixture,
        "cargo_registries_local_token",
        "cargo-local-token-4",
    );
    let (port, serving) = registry_stand_in();
    let cargo_home = fixture.scratch_dir("cargo-home");
    std::fs::write(
        cargo_home.join("config.toml"),
        format!(
            "[registries.local]\nindex = \"sparse+http://127.0.0.1:{port}/\"\n\
             credential-provider = [{safix:?}, \"--only\", \"cargo_registries_local_token\", \
             \"--repository\", {repo:?}]\n",
            safix = harness::safix(),
            repo = fixture.repo.display().to_string(),
        ),
    )
    .unwrap();
    let inner = fixture.command(&[]);
    let mut command =
        harness::confined(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    for (variable, value) in inner.get_envs() {
        match value {
            Some(value) => command.env(variable, value),
            None => command.env_remove(variable),
        };
    }
    let output = command
        .args(["owner", "--list", "some-crate", "--registry", "local"])
        .current_dir(fixture.scratch_dir("elsewhere"))
        .env("CARGO_HOME", &cargo_home)
        .env(NO_NIX.0, NO_NIX.1)
        .env("CARGO_NET_OFFLINE", "false")
        .env_remove("CARGO_REGISTRIES_LOCAL_TOKEN")
        .env_remove("CARGO_REGISTRY_TOKEN")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = std::net::TcpStream::connect(("127.0.0.1", port))
        .and_then(|mut quit| quit.write_all(b"GET /quit HTTP/1.1\r\n\r\n"));
    let authorization = serving.join().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("alice-owner"),
        "{stderr}"
    );
    assert_eq!(authorization.as_deref(), Some("cargo-local-token-4"));
    let last = records(&fixture).pop().unwrap();
    assert_eq!(last["command"], "cargo");
    assert_eq!(last["entries"], json!(["cargo_registries_local_token"]));
}

/// A credential nothing stores is refused as one, however it is selected,
/// rather than reported as undeclared.
#[test]
fn an_unstored_credential_is_refused_in_words() {
    let fixture = declared(
        "AWS_ACCESS_KEY_ID = { stored = false }\nAWS_SECRET_ACCESS_KEY = { stored = false }",
    );
    for selection in [&["--all"][..], &["--only", "aws_access_key_id"]] {
        let mut arguments = vec!["credential", "aws"];
        arguments.extend_from_slice(selection);
        let refusal = fixture.run_graphical_env(&arguments, &[NO_NIX]);
        assert_eq!(refusal.refusal_code(), "entry_not_stored");
        assert!(refusal.stdout.is_empty());
    }
}
