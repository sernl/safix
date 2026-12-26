//! A Keeper command whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Read in the source of Keeper Commander 18.2.1
//! (<https://github.com/Keeper-Security/Commander>, tag `v18.2.1`):
//! `commands/record.py` for the order `get` looks a name up in and the members
//! `--format json --legacy` prints, `record.py` for the mask of a password the
//! account may not view, `commands/utils.py` and `auth/console_ui.py` for what
//! a login that would have to ask says, `cli.py` for the exit statuses, and
//! `__main__.py` for the file named like the command that is run as a script.
//! The signed-out answer was copied from the 18.2.1 command on 2026-12-25, and
//! the JSON from its own `get` over records put in its cache by hand. Nothing
//! was observed against an account, and nixpkgs does not package Commander, so
//! no check runs it.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_KEEPER_STUB_FORBIDDEN` appears in its argument vector or its
//! environment, it refuses to run anywhere but `/`, where no file can be taken
//! for a script of commands, and it refuses every command but the one `get`,
//! recording each.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env`, `stdin` (how many bytes standard
//! input held) and `exit`.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use serde_json::{Map, Value, json};

/// Where the records, the spool and the switches live.
const SPOOL: &str = "SAFIX_KEEPER_STUB_SPOOL";
/// No account is configured, so a login asks for an email.
const NO_ACCOUNT: &str = "SAFIX_KEEPER_STUB_NO_ACCOUNT";
/// The persistent login needs an answer nobody can give.
const LOGIN_EXPIRED: &str = "SAFIX_KEEPER_STUB_LOGIN_EXPIRED";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_KEEPER_STUB_FORBIDDEN";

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
    if std::env::current_dir().ok() != Some(PathBuf::from("/")) {
        record("exit", "in-a-directory");
        refuse("safix runs keeper from / alone: a file named 'get' elsewhere would be a script");
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        [
            "--skip-scan",
            "get",
            "--format",
            "json",
            "--legacy",
            "--",
            uid,
        ] => get(uid),
        other => {
            record("exit", "forbidden");
            refuse(&format!("safix never runs `keeper {}`", other.join(" ")));
        }
    }
}

/// `get --format json --legacy -- <uid>`: a login, the vault, then one object.
fn get(uid: &str) -> ! {
    let mut held = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut held);
    record("stdin", &held.len().to_string());
    if std::env::var_os(NO_ACCOUNT).is_some() {
        record("exit", "no-account");
        print!("Email: ");
        refuse(
            "Data center: US\nUse keeper login --server <region> to change (US, EU, AU, CA, JP, GOV)\n",
        );
    }
    if std::env::var_os(LOGIN_EXPIRED).is_some() {
        record("exit", "login-expired");
        eprintln!(
            "Persistent login is not working in this non-interactive environment (possibly due \
             to an IP/location change). Re-run Commander/Docker setup from this network, then \
             restart the service."
        );
        std::process::exit(0);
    }
    let records: Map<String, Value> = std::fs::read_to_string(spool().join("records.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    if let Some(found) = records.get(uid) {
        shown(uid, found);
    }
    // No UID matched, so Commander looks for the argument in every title.
    let titled: Vec<(&String, &Value)> = records
        .iter()
        .filter(|(_, held)| {
            at(held, "title")
                .as_str()
                .is_some_and(|title| title.to_lowercase().contains(&uid.to_lowercase()))
        })
        .collect();
    match titled.as_slice() {
        [] => {
            record("exit", "absent");
            refuse(&format!("get: Cannot find any object with UID: {uid}"));
        }
        [(found, held)] => shown(found, held),
        several => {
            let rows: Vec<Value> = several
                .iter()
                .map(|(found, held)| json!({ "uid": found, "type": "record", "title": at(held, "title") }))
                .collect();
            record("exit", "several");
            println!(
                "{}",
                serde_json::to_string_pretty(&rows).unwrap_or_default()
            );
            std::process::exit(0);
        }
    }
}

/// One record, its empty members left out as Commander leaves them out.
fn shown(uid: &str, found: &Value) -> ! {
    let mut object = Map::new();
    object.insert("record_uid".to_owned(), json!(uid));
    object.insert("source".to_owned(), json!("classic"));
    object.insert("title".to_owned(), at(found, "title").clone());
    object.insert("record_type".to_owned(), json!("login"));
    for member in ["login", "password", "login_url", "notes"] {
        if let Some(value) = at(found, member).as_str().filter(|value| !value.is_empty()) {
            object.insert(member.to_owned(), json!(value));
        }
    }
    object.insert("version".to_owned(), json!(3));
    object.insert("shared".to_owned(), json!(false));
    object.insert("revision".to_owned(), json!(1));
    object.insert("folder".to_owned(), json!({ "uid": null, "path": "/" }));
    record("exit", "0");
    println!(
        "{}",
        serde_json::to_string_pretty(&object).unwrap_or_default()
    );
    std::process::exit(0);
}

fn spool() -> PathBuf {
    PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the keeper stub needs {SPOOL}");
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
