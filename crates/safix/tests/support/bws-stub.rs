//! A Bitwarden Secrets Manager command whose behaviour is asserted rather than
//! assumed.
//!
//! # How its fidelity was established
//!
//! Read in the source of `bws` 2.1.0 (<https://github.com/bitwarden/sdk-sm>,
//! `crates/bws/src/cli.rs`, `main.rs`, `command/secret.rs`, `render.rs`), and
//! every answer below then copied from what the vendor's own 2.1.0 build
//! printed on 2026-12-25 against a local server: the listing's shape, `[]` for
//! an empty project, `Missing access token`, `Doesn't contain a decryption
//! key`, and `Received error message from server: [404 Not Found]` and `[400
//! Bad Request] {"error": "invalid_client"}`. That server answered with the
//! token and the ciphertexts of `crates/fake-server`, the fake the tool's own
//! repository ships, which itself has no route for a project's secrets. How
//! Bitwarden's service answers was not observed.
//!
//! No check of this repository runs the real command: nixpkgs marks `bws`
//! unfree, so naming it from a check would fail evaluation for every consumer
//! who has not allowed unfree packages.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_BWS_STUB_FORBIDDEN` appears in its argument vector or its
//! environment, and it refuses `--access-token` and every command but `secret
//! list`, recording each, so a test reads one file to assert that safix asked
//! nothing but reads.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env` and `exit`.

use std::io::Write as _;
use std::path::PathBuf;

use serde_json::{Value, json};

/// Where the projects, the spool and the switches live.
const SPOOL: &str = "SAFIX_BWS_STUB_SPOOL";
/// The identity service rejects the token.
const REJECTED: &str = "SAFIX_BWS_STUB_REJECTED";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_BWS_STUB_FORBIDDEN";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    let environment: Vec<String> = std::env::vars()
        .filter(|(name, _)| name != FORBIDDEN)
        .map(|(name, value)| format!("{name}={value}").replace('\n', " "))
        .collect();
    record("env", &environment.join(" "));

    for word in listed(FORBIDDEN) {
        if arguments.iter().any(|argument| argument.contains(&word)) {
            record("exit", "value-in-argv");
            refuse(&format!(
                "the argument vector carries the fixture value '{word}'"
            ));
        }
        if environment.iter().any(|variable| variable.contains(&word)) {
            record("exit", "value-in-environment");
            refuse(&format!(
                "the environment carries the fixture value '{word}'"
            ));
        }
    }
    if arguments
        .iter()
        .any(|argument| argument.starts_with("--access-token") || argument == "-t")
    {
        record("exit", "token-in-argv");
        refuse("safix never passes --access-token");
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["secret", "list", project, "--output", "json"] => list(project),
        other => {
            record("exit", "forbidden");
            refuse(&format!("safix never runs `bws {}`", other.join(" ")));
        }
    }
}

/// `secret list <project-id> --output json`.
fn list(project: &str) -> ! {
    match std::env::var("BWS_ACCESS_TOKEN") {
        Err(_) => complain("no-token", "Missing access token", 65),
        Ok(token) if !token.contains(':') => {
            complain("malformed-token", "Doesn't contain a decryption key", 67)
        }
        Ok(_) if std::env::var_os(REJECTED).is_some() => complain(
            "rejected-token",
            "Received error message from server: [400 Bad Request] {\"error\": \"invalid_client\"}",
            107,
        ),
        Ok(_) => {}
    }
    let projects: Value = std::fs::read_to_string(spool().join("projects.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}));
    let Some(secrets) = projects.get(project).and_then(Value::as_array) else {
        complain(
            "no-project",
            "Received error message from server: [404 Not Found] {\"message\": \"Resource not \
             found.\"}",
            99,
        );
    };
    let printed: Vec<Value> = secrets
        .iter()
        .enumerate()
        .map(|(index, secret)| {
            json!({
                "id": format!("00000000-0000-0000-0000-{index:012}"),
                "organizationId": "00000000-0000-0000-0000-0000000000aa",
                "projectId": project,
                "key": at(secret, "key"),
                "value": at(secret, "value"),
                "note": secret.get("note").cloned().unwrap_or_else(|| json!("")),
                "creationDate": "2026-12-24T00:00:00Z",
                "revisionDate": "2026-12-24T00:00:00Z",
            })
        })
        .collect();
    record("exit", "0");
    println!(
        "{}",
        serde_json::to_string_pretty(&printed).unwrap_or_default()
    );
    std::process::exit(0);
}

/// One failure in the shape `color_eyre` prints it.
fn complain(exit: &str, message: &str, line: u32) -> ! {
    record("exit", exit);
    refuse(&format!(
        "Error: \n   0: {message}\n\nLocation:\n   crates/bws/src/main.rs:{line}\n\nBacktrace \
         omitted. Run with RUST_BACKTRACE=1 environment variable to display it.\nRun with \
         RUST_BACKTRACE=full to include source snippets."
    ));
}

fn spool() -> PathBuf {
    PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the bws stub needs {SPOOL}");
        std::process::exit(70);
    }))
}

fn listed(variable: &str) -> Vec<String> {
    std::env::var(variable)
        .unwrap_or_default()
        .split(',')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn record(file: &str, line: &str) {
    let Some(spool) = std::env::var_os(SPOOL) else {
        return;
    };
    if let Ok(mut handle) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(PathBuf::from(spool).join(file))
    {
        let _ = writeln!(handle, "{line}");
    }
}

fn refuse(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

/// A member of an object, or null where it has none.
fn at<'a>(object: &'a Value, member: &str) -> &'a Value {
    object.get(member).unwrap_or(&Value::Null)
}
