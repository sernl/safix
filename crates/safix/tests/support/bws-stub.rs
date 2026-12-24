//! A Bitwarden Secrets Manager command whose behaviour is asserted rather than
//! assumed.
//!
//! # How its fidelity was established
//!
//! Read in the source of `bws` 2.1.0 (<https://github.com/bitwarden/sdk-sm>,
//! `crates/bws/src/cli.rs` for the `BWS_ACCESS_TOKEN` variable and the
//! `secret` subcommands, `command/secret.rs` for `secret list <project-id>`
//! fetching every secret of the project with its value, `render.rs` for the
//! pretty JSON array and its trailing newline). Nothing was observed against
//! the real tool: nixpkgs marks `bws` unfree, so no check of this repository may
//! name it, and the fake server in its own repository serves only the tool's
//! own tests.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_BWS_STUB_FORBIDDEN` appears in its argument vector, and it refuses
//! `--access-token` and every command but `secret list`, recording each, so a
//! test reads one file to assert that safix asked nothing but reads.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env` and `exit`.

use std::io::Write as _;
use std::path::PathBuf;

use serde_json::{Value, json};

/// Where the projects, the spool and the switches live.
const SPOOL: &str = "SAFIX_BWS_STUB_SPOOL";
/// A comma-separated list of words that may appear in no argument vector.
const FORBIDDEN: &str = "SAFIX_BWS_STUB_FORBIDDEN";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    let environment: Vec<String> = std::env::vars()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    record("env", &environment.join(" "));

    for word in listed(FORBIDDEN) {
        if arguments.iter().any(|argument| argument.contains(&word)) {
            record("exit", "value-in-argv");
            refuse(&format!("the argument vector carries the fixture value '{word}'"));
        }
    }
    if arguments.iter().any(|argument| argument.starts_with("--access-token") || argument == "-t") {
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
    if std::env::var_os("BWS_ACCESS_TOKEN").is_none_or(|value| value.is_empty()) {
        record("exit", "no-token");
        refuse("Error: Missing access token");
    }
    let projects: Value = std::fs::read_to_string(spool().join("projects.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}));
    let Some(secrets) = projects.get(project).and_then(Value::as_array) else {
        record("exit", "no-project");
        refuse("Error: Resource not found");
    };
    let printed: Vec<Value> = secrets
        .iter()
        .enumerate()
        .map(|(index, secret)| {
            json!({
                "object": "secret",
                "id": format!("00000000-0000-0000-0000-{index:012}"),
                "organizationId": "00000000-0000-0000-0000-0000000000aa",
                "projectId": project,
                "key": secret["key"],
                "value": secret["value"],
                "note": secret.get("note").cloned().unwrap_or_else(|| json!("")),
                "creationDate": "2026-12-24T00:00:00Z",
                "revisionDate": "2026-12-24T00:00:00Z",
            })
        })
        .collect();
    record("exit", "0");
    println!("{}", serde_json::to_string_pretty(&printed).unwrap_or_default());
    std::process::exit(0);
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
