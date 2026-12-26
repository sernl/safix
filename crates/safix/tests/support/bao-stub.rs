//! An `OpenBao` or `HashiCorp` Vault client whose behaviour is asserted rather
//! than assumed.
//!
//! # Where its fidelity comes from
//!
//! Every answer below was recorded from `bao` 2.7.2 (nixpkgs `openbao`) against
//! `bao server -dev` on 2026-12-24: the JSON shapes of `kv get`, `kv put`,
//! `kv patch` and `kv list` with `-format=json`, the exit status 2 on every
//! refusal, and the refusal texts the runtime reads (`No value found at`,
//! `check-and-set parameter did not match the current version`, the 404 of a
//! patch onto a missing or deleted secret, the 403 `permission denied` of a
//! token the server does not accept, the `{}` and exit 2 of an empty listing).
//! `checks.safix-openbao-cli` drives the real `bao` against a dev server, so
//! this stub is not the only instrument for `OpenBao`. `HashiCorp` Vault is unfree
//! in nixpkgs and no check runs it; the stub answers for it on the strength of
//! the shared `kv` interface, which Vault's own pages for 2.x document
//! (<https://developer.hashicorp.com/vault/docs/commands/kv/put> and
//! .../kv/patch, fetched 2026-12-24), and that is stated as unobserved in
//! `docs/guides/secret-servers.md`.
//!
//! # What it enforces rather than records
//!
//! - An invocation whose argument vector or environment carries a value it
//!   holds, or a line of the spool's `forbidden` file, fails.
//! - `kv` verbs other than `get`, `put`, `patch` and `list` fail: safix never
//!   deletes, destroys or rolls back.
//! - A `kv` invocation without `-format=json` fails, because the runtime
//!   parses JSON and the client's default is a table.
//! - A write without `-cas` fails, so check-and-set is a property the thing
//!   safix runs enforces.
//!
//! # Switches
//!
//! - `SAFIX_BAO_STUB_SEALED`: every request answers the 503 a sealed server
//!   gets.
//! - `SAFIX_BAO_STUB_SIGNED_OUT`: every request answers the 403 an unaccepted
//!   token gets.
//! - `SAFIX_BAO_STUB_REFUSES=<path>`: requests on that path answer 403.
//! - `SAFIX_BAO_STUB_MOVES=<path>`: after answering a read of that path, the
//!   secret gains a version, as if another writer had written it.
//! - `SAFIX_BAO_STUB_KV1`: the mount answers the way a KV version 1 engine
//!   does.
//! - `SAFIX_BAO_STUB_GARBLES`: a write is answered as done and keeps the value
//!   sent with a `!` after it.
//!
//! Only a secret's newest version is kept, so `-version` names that one or
//! finds nothing.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

/// Where the stub's secrets, its record and its forbidden list live.
const SPOOL: &str = "SAFIX_BAO_STUB_SPOOL";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    refuse_a_value_in_argv_or_environment(&arguments);
    if named("SAFIX_BAO_STUB_SEALED").is_some() {
        sealed("auth/token/lookup-self");
    }
    if named("SAFIX_BAO_STUB_SIGNED_OUT").is_some() {
        forbidden("auth/token/lookup-self");
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["token", "lookup", rest @ ..] => {
            let _ = rest;
            println!(r#"{{"data":{{"display_name":"token","policies":["root"]}}}}"#);
            std::process::exit(0);
        }
        ["kv", verb, rest @ ..] => kv(verb, rest),
        other => refuse(&format!(
            "Usage: bao <command> [args]\n(stub) {}",
            other.join(" ")
        )),
    }
}

/// One `kv` invocation.
fn kv(verb: &str, rest: &[&str]) -> ! {
    if !rest.contains(&"-format=json") {
        refuse("(stub) the runtime parses JSON, and this invocation carries no -format=json");
    }
    let mut mount = None;
    let mut cas = None;
    let mut positional = Vec::new();
    let mut version = None;
    for word in rest {
        if let Some(value) = word.strip_prefix("-mount=") {
            mount = Some(value.to_owned());
        } else if let Some(value) = word.strip_prefix("-cas=") {
            cas = value.parse::<u64>().ok();
        } else if let Some(value) = word.strip_prefix("-version=") {
            version = value.parse::<u64>().ok();
        } else if !word.starts_with('-') {
            positional.push(*word);
        }
    }
    let Some(mount) = mount else {
        refuse("(stub) every kv invocation from safix names -mount");
    };
    let Some(path) = positional.first().copied() else {
        refuse("Not enough arguments (expected 1, got 0)");
    };
    if named("SAFIX_BAO_STUB_REFUSES").as_deref() == Some(path) {
        forbidden(&format!("{mount}/data/{path}"));
    }
    match verb {
        "get" => get(&mount, path, version),
        "put" | "patch" => write(verb, &mount, path, cas, positional.get(1).copied()),
        "list" => list(&mount, path),
        other => refuse(&format!(
            "(stub) safix never runs `kv {other}`: no mode deletes, destroys or rolls back"
        )),
    }
}

fn get(mount: &str, path: &str, version: Option<u64>) -> ! {
    let Some(secret) =
        load(path).filter(|secret| version.is_none_or(|version| version == secret.version))
    else {
        refuse(&format!("No value found at {mount}/data/{path}"));
    };
    let data = secret
        .data
        .as_ref()
        .map_or_else(|| String::from("null"), object);
    if named("SAFIX_BAO_STUB_KV1").is_some() {
        println!(
            r#"{{"request_id":"stub","lease_id":"","lease_duration":2764800,"renewable":false,"data":{data},"warnings":null}}"#
        );
    } else {
        println!(
            r#"{{"request_id":"stub","lease_id":"","lease_duration":0,"renewable":false,"data":{{"data":{data},"metadata":{{"created_time":"2026-12-24T02:02:44Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":{}}}}},"warnings":null}}"#,
            secret.version
        );
    }
    if version.is_none() && named("SAFIX_BAO_STUB_MOVES").as_deref() == Some(path) {
        let mut moved = secret;
        moved.version = moved.version.saturating_add(1);
        store(path, &moved);
    }
    std::process::exit(0);
}

fn write(verb: &str, mount: &str, path: &str, cas: Option<u64>, assignment: Option<&str>) -> ! {
    let Some(cas) = cas else {
        refuse("(stub) every write from safix carries -cas");
    };
    let Some(key) = assignment.and_then(|word| word.strip_suffix("=-")) else {
        refuse("(stub) every write from safix reads its value from standard input as <key>=-");
    };
    let existing = load(path);
    let url_verb = if verb == "patch" { "PATCH" } else { "PUT" };
    let current = existing.as_ref().map_or(0, |secret| secret.version);
    if verb == "patch" && existing.as_ref().is_none_or(|secret| secret.data.is_none()) {
        refuse(&format!(
            "Error writing data to {mount}/data/{path}: Error making API request.\n\nURL: PATCH http://127.0.0.1:8200/v1/{mount}/data/{path}\nCode: 404. Errors:\n\n"
        ));
    }
    if cas != current {
        refuse(&format!(
            "Error writing data to {mount}/data/{path}: Error making API request.\n\nURL: {url_verb} http://127.0.0.1:8200/v1/{mount}/data/{path}\nCode: 400. Errors:\n\n* check-and-set parameter did not match the current version"
        ));
    }
    let mut value = Vec::new();
    if std::io::stdin().lock().read_to_end(&mut value).is_err() {
        refuse("(stub) the value could not be read from standard input");
    }
    let Ok(mut value) = String::from_utf8(value) else {
        refuse("(stub) the value is not UTF-8");
    };
    if named("SAFIX_BAO_STUB_GARBLES").is_some() {
        value.push('!');
    }
    let mut data = match (verb, existing) {
        (
            "patch",
            Some(Secret {
                data: Some(data), ..
            }),
        ) => data,
        _ => BTreeMap::new(),
    };
    data.insert(key.to_owned(), value);
    let version = current.saturating_add(1);
    store(
        path,
        &Secret {
            version,
            data: Some(data),
        },
    );
    record("writes", &format!("{verb} {path} {key}"));
    println!(
        r#"{{"request_id":"stub","lease_id":"","lease_duration":0,"renewable":false,"data":{{"created_time":"2026-12-24T02:02:44Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":{version}}},"warnings":null}}"#
    );
    std::process::exit(0);
}

fn list(mount: &str, prefix: &str) -> ! {
    let mut children: Vec<String> = names()
        .into_iter()
        .filter_map(|name| name.strip_prefix(prefix).map(str::to_owned))
        .map(|rest| match rest.split_once('/') {
            Some((folder, _)) => format!("{folder}/"),
            None => rest,
        })
        .collect();
    children.sort();
    children.dedup();
    if children.is_empty() {
        println!("{{}}");
        eprintln!("No value found at {mount}/metadata/{prefix}");
        std::process::exit(2);
    }
    println!("{}", serde_json::to_string(&children).unwrap_or_default());
    std::process::exit(0);
}

/// One stored secret: its newest version, and that version's data or none
/// where it was deleted.
#[derive(serde::Serialize, serde::Deserialize)]
struct Secret {
    version: u64,
    data: Option<BTreeMap<String, String>>,
}

fn object(data: &BTreeMap<String, String>) -> String {
    serde_json::to_string(data).unwrap_or_default()
}

fn file_of(path: &str) -> PathBuf {
    spool().join("kv").join(path.replace('/', "%"))
}

fn load(path: &str) -> Option<Secret> {
    serde_json::from_str(&std::fs::read_to_string(file_of(path)).ok()?).ok()
}

fn store(path: &str, secret: &Secret) {
    let file = file_of(path);
    if let Some(parent) = file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(file, serde_json::to_string(secret).unwrap_or_default());
}

fn names() -> Vec<String> {
    std::fs::read_dir(spool().join("kv"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| name.replace('%', "/"))
        .collect()
}

/// Every value the stub holds, and every line of the spool's `forbidden` file.
fn values() -> Vec<String> {
    let mut held: Vec<String> = names()
        .iter()
        .filter_map(|name| load(name))
        .filter_map(|secret| secret.data)
        .flat_map(BTreeMap::into_values)
        .collect();
    held.extend(
        std::fs::read_to_string(spool().join("forbidden"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned),
    );
    held.retain(|value| value.trim().len() >= 4);
    held
}

fn refuse_a_value_in_argv_or_environment(arguments: &[String]) {
    let held = values();
    let environment: Vec<String> = std::env::vars()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    for word in arguments.iter().chain(environment.iter()) {
        for value in &held {
            for line in value.lines().filter(|line| line.len() >= 4) {
                if word.contains(line) {
                    refuse(&format!(
                        "(stub) an argument or environment variable carries a value: {word}"
                    ));
                }
            }
        }
    }
}

/// The 403 a token the server does not accept gets, as `bao` 2.7.2 prints it.
fn forbidden(path: &str) -> ! {
    refuse(&format!(
        "Error making API request.\n\nURL: GET http://127.0.0.1:8200/v1/{path}\nCode: 403. Errors:\n\n* permission denied"
    ));
}

/// The 503 a sealed server answers every request with, as `bao` 2.7.2 prints
/// it.
fn sealed(path: &str) -> ! {
    refuse(&format!(
        "Error making API request.\n\nURL: GET http://127.0.0.1:8200/v1/{path}\nCode: 503. Errors:\n\n* Vault is sealed"
    ));
}

fn spool() -> PathBuf {
    PathBuf::from(named(SPOOL).unwrap_or_else(|| refuse(&format!("{SPOOL} names no directory"))))
}

fn named(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())
}

fn record(name: &str, line: &str) {
    let spool = spool();
    let _ = std::fs::create_dir_all(&spool);
    let path = spool.join(name);
    let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
    existing.push_str(line);
    existing.push('\n');
    let _ = std::fs::write(path, existing);
}

fn refuse(message: &str) -> ! {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{message}\n").as_bytes());
    std::process::exit(2);
}
