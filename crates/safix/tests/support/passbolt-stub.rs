//! A Passbolt command whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Read in the source of `go-passbolt-cli` 0.5.2, the version nixpkgs packages
//! (`internal/cmd/resource/get.go` and `json.go` for `get resource --json` and
//! the members it prints; `internal/util/client.go` for the login every command
//! makes and the wording of each way it fails) and of the `go-passbolt` 0.8.3
//! library it links (`api/errors.go` for `API error (code <status>)`). The
//! answers for a missing address, a passphrase asked for on closed standard
//! input, a key that does not unlock and an unreachable server were copied from
//! the packaged client on 2026-12-25. `tests/passbolt_client.rs` drives the same
//! read through the real client, so a difference between this file and the tool
//! shows up there. How a Passbolt server itself answers was not observed.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_PASSBOLT_STUB_FORBIDDEN` appears in its argument vector or its
//! environment, and it refuses every command but `get resource --id <id>
//! --json`, recording each, so a test reads one file to assert that safix asked
//! nothing but reads.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env`, `stdin` (how many bytes standard
//! input held) and `exit`.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use serde_json::{Value, json};

/// Where the resources, the spool and the switches live.
const SPOOL: &str = "SAFIX_PASSBOLT_STUB_SPOOL";
/// How the login fails: the client's own words, or nothing where it succeeds.
const LOGIN_FAILS: &str = "SAFIX_PASSBOLT_STUB_LOGIN_FAILS";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_PASSBOLT_STUB_FORBIDDEN";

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

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["get", "resource", "--id", id, "--json"] => get(id),
        other => {
            record("exit", "forbidden");
            refuse(&format!("safix never runs `passbolt {}`", other.join(" ")));
        }
    }
}

/// `get resource --id <id> --json`: a login, then one resource.
fn get(id: &str) -> ! {
    let mut held = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut held);
    record("stdin", &held.len().to_string());
    if let Ok(words) = std::env::var(LOGIN_FAILS) {
        record("exit", "not-logged-in");
        refuse(&format!("Error: {words}"));
    }
    let resources: Value = std::fs::read_to_string(spool().join("resources.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}));
    let Some(resource) = resources.get(id) else {
        record("exit", "absent");
        refuse("Error: getting resource: API error (code 404): The resource does not exist.");
    };
    let member = |name: &str| resource.get(name).cloned().unwrap_or_else(|| json!(""));
    record("exit", "0");
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "folder_parent_id": "",
            "name": member("name"),
            "username": member("username"),
            "uri": member("uri"),
            "password": member("password"),
            "description": member("description"),
            "metadata": {
                "name": member("name"), "username": member("username"), "uri": member("uri"),
            },
            "secret": { "password": member("password") },
            "deleted": false,
            "expired": false,
        }))
        .unwrap_or_default()
    );
    std::process::exit(0);
}

fn spool() -> PathBuf {
    PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the passbolt stub needs {SPOOL}");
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
