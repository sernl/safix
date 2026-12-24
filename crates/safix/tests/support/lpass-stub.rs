//! An `lpass` whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Every answer below was read in the source of `lastpass-cli` 1.6.2, the
//! version nixpkgs packages (`nix build nixpkgs#lastpass-cli.src`): `cmd-show.c`
//! for the match rule, the multiple-match message on standard output and its
//! exit status zero, and the `Could not find specified account(s).` death;
//! `json-format.c` for the JSON keys; `cmd-edit.c` and `edit.c` for `edit
//! --non-interactive`, which reads standard input to end of stream, drops one
//! trailing newline, creates a site account for a name that matches nothing,
//! dies on a name that matches several, and refuses `--field` on a site
//! account; `account_set_url` in `blob.c` for the `http://` a url naming no
//! scheme is given; `cmd-ls.c` for the one-name-per-line listing when standard output
//! is not a terminal; `cmd-sync.c` and `cmd.c` for `sync`, which downloads
//! nothing and dies with `Could not find decryption key` when nobody logged in;
//! `blob.c` for `--sync=now`, the refresh. `tests/lastpass_mock.rs` drives the
//! same invocations against the real client built with the mock server its own
//! test suite links, so a difference between this file and the tool shows up
//! there. What the mock cannot show is the service's own answers.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_LPASS_STUB_FORBIDDEN` appears in its argument vector or its
//! environment, so "no value travels either" is enforced by the program safix
//! runs. It refuses `rm`, `mv`, `duplicate`, `generate`, `import`, `export`,
//! `login`, `logout` and `passwd` outright, recording each, so a test asserts
//! that nothing was deleted by reading one file.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env`, `stdin` (hex) and `exit`, and a
//! line in `mutations` for every write it accepted.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use serde_json::{Map, Value, json};

/// Where the store, the spool and the switches live.
const SPOOL: &str = "SAFIX_LPASS_STUB_SPOOL";
/// `sync` answers that nobody is logged in.
const SIGNED_OUT: &str = "SAFIX_LPASS_STUB_SIGNED_OUT";
/// The refresh, `ls --sync=now`, cannot reach the service.
const SYNC_FAILS: &str = "SAFIX_LPASS_STUB_SYNC_FAILS";
/// A comma-separated list of names whose `edit` refuses.
const REFUSES: &str = "SAFIX_LPASS_STUB_REFUSES";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_LPASS_STUB_FORBIDDEN";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    let environment: Vec<String> = std::env::vars()
        .filter(|(name, _)| name != FORBIDDEN)
        .map(|(name, value)| format!("{name}={value}").replace('\n', " "))
        .collect();
    record("env", &environment.join(" "));

    for word in forbidden() {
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
        ["sync", ..] => sync(),
        ["show", rest @ ..] => show(rest),
        ["edit", rest @ ..] => edit(rest),
        ["ls", rest @ ..] => ls(rest),
        [
            verb @ ("rm" | "mv" | "duplicate" | "generate" | "import" | "export" | "login"
            | "logout" | "passwd" | "add" | "share"),
            ..,
        ] => {
            record("exit", &format!("forbidden-{verb}"));
            refuse(&format!("safix never runs `lpass {verb}`"));
        }
        other => {
            record("exit", "unknown");
            refuse(&format!("unexpected invocation: {}", other.join(" ")));
        }
    }
}

/// `sync`: load the key and wait for the upload queue, which here is empty.
fn sync() -> ! {
    if std::env::var_os(SIGNED_OUT).is_some() {
        record("exit", "signed-out");
        refuse(
            "Error: Could not find decryption key. Perhaps you need to login with `lpass login`.",
        );
    }
    record("exit", "ok");
    std::process::exit(0);
}

/// `show --sync=no --json <name>`.
fn show(rest: &[&str]) -> ! {
    if !rest.contains(&"--json") || !rest.contains(&"--sync=no") {
        refuse("safix reads `show` through --json and --sync=no alone");
    }
    let Some(name) = rest.iter().rev().find(|word| !word.starts_with('-')) else {
        refuse("Usage: lpass show [--sync=auto|now|no] [--json] {NAME|UNIQUEID}");
    };
    let accounts = load();
    let found = matching(&accounts, name);
    match found.as_slice() {
        [] => {
            record("exit", "absent");
            refuse("Error: Could not find specified account(s).");
        }
        [only] => {
            let account = accounts.get(only).unwrap_or(&Value::Null);
            let mut object = Map::new();
            for key in ["id", "name", "fullname", "username", "password"] {
                object.insert(key.to_owned(), at(account, key).clone());
            }
            object.insert("last_modified_gmt".to_owned(), json!("1766534400"));
            object.insert("last_touch".to_owned(), json!("0"));
            for key in ["group", "url", "note"] {
                object.insert(key.to_owned(), at(account, key).clone());
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json!([object])).unwrap_or_default()
            );
            record("exit", "shown");
            std::process::exit(0);
        }
        several => {
            println!("Multiple matches found.");
            for id in several {
                println!(
                    "{} [id: {id}]",
                    accounts
                        .get(id)
                        .and_then(|account| at(account, "fullname").as_str())
                        .unwrap_or("")
                );
            }
            record("exit", "several");
            std::process::exit(0);
        }
    }
}

/// `edit --non-interactive --<field> <name>`, its value on standard input.
fn edit(rest: &[&str]) -> ! {
    if !rest.contains(&"--non-interactive") {
        refuse("without --non-interactive lpass opens $EDITOR on a temporary file");
    }
    if !rest.contains(&"--sync=no") {
        refuse("safix edits the local copy it refreshed, through --sync=no alone");
    }
    if rest.iter().any(|word| word.starts_with("--field")) {
        refuse(
            "Error: Editing fields of entries that are not secure notes is currently not supported.",
        );
    }
    let field = if rest.contains(&"--password") || rest.contains(&"-p") {
        "password"
    } else if rest.contains(&"--username") || rest.contains(&"-u") {
        "username"
    } else if rest.contains(&"--url") {
        "url"
    } else if rest.contains(&"--notes") {
        "note"
    } else {
        refuse("safix edits one named field per invocation");
    };
    let Some(name) = rest.iter().rev().find(|word| !word.starts_with('-')) else {
        refuse("Usage: lpass edit [--non-interactive] {--password|...} {NAME|UNIQUEID}");
    };
    if refusing().iter().any(|refused| refused == name) {
        record("exit", "refused");
        refuse(&format!("Error: the service refused the change to {name}"));
    }

    let mut value = Vec::new();
    if std::io::stdin().lock().read_to_end(&mut value).is_err() {
        refuse("Error: fread(tmpfile)");
    }
    record("stdin", &hex(&value));
    if value.last() == Some(&b'\n') {
        value.pop();
    }
    let Ok(text) = String::from_utf8(value) else {
        refuse("the fixture store holds text values only");
    };

    let mut accounts = load();
    let found = matching(&accounts, name);
    let id = match found.as_slice() {
        [] => {
            let id = format!("{}", accounts.len().saturating_add(1000));
            let (group, short) = name.rsplit_once('/').unwrap_or(("", name));
            accounts.insert(
                id.clone(),
                json!({
                    "id": id, "name": short, "fullname": name, "group": group,
                    "username": "", "password": "", "url": "http://", "note": "",
                }),
            );
            record("mutations", &format!("create {name}"));
            id
        }
        [only] => only.clone(),
        _ => refuse(&format!(
            "Error: Multiple matches found for '{name}'. You must specify an ID instead of a name."
        )),
    };
    if let Some(account) = accounts.get_mut(&id).and_then(Value::as_object_mut) {
        // `account_set_url` gives a url that names no scheme one.
        let stored = if field == "url" && !text.contains("://") {
            json!(format!("http://{text}"))
        } else {
            json!(text)
        };
        account.insert(field.to_owned(), stored);
    }
    record("mutations", &format!("edit {id} {field}"));
    save(&accounts);
    record("exit", "edited");
    std::process::exit(0);
}

/// `ls --format=%aN [GROUP]`, with standard output not a terminal.
fn ls(rest: &[&str]) -> ! {
    if !rest.contains(&"--format=%aN") {
        refuse("safix lists through --format=%aN alone");
    }
    if rest.contains(&"--sync=now") && std::env::var_os(SYNC_FAILS).is_some() {
        record("exit", "sync-failed");
        refuse(
            "Error: Unable to fetch blob. Either your session is invalid and you need to login with `lpass login`, you need to synchronize, your blob is empty, or there is something wrong with your internet connection.",
        );
    }
    let group = rest.iter().rev().find(|word| !word.starts_with('-'));
    let accounts = load();
    let mut names: Vec<&str> = accounts
        .values()
        .filter_map(|account| at(account, "fullname").as_str())
        .filter(|fullname| match group {
            None => true,
            Some(group) => fullname.strip_prefix(group).is_some_and(|tail| {
                tail.is_empty() || tail.starts_with('/') || group.ends_with('/')
            }),
        })
        .collect();
    names.sort_unstable();
    for name in names {
        println!("{name}");
    }
    record("exit", "listed");
    std::process::exit(0);
}

/// The ids of every account an argument matches: its id, else its name or full
/// name, as `find_matching_accounts` matches.
fn matching(accounts: &BTreeMap<String, Value>, name: &str) -> Vec<String> {
    if name != "0" && accounts.contains_key(name) {
        return vec![name.to_owned()];
    }
    accounts
        .iter()
        .filter(|(_, account)| at(account, "name") == name || at(account, "fullname") == name)
        .map(|(id, _)| id.clone())
        .collect()
}

fn spool() -> PathBuf {
    PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the lpass stub needs {SPOOL}");
        std::process::exit(70);
    }))
}

fn load() -> BTreeMap<String, Value> {
    std::fs::read_to_string(spool().join("accounts.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save(accounts: &BTreeMap<String, Value>) {
    let _ = std::fs::write(
        spool().join("accounts.json"),
        serde_json::to_string_pretty(accounts).unwrap_or_default(),
    );
}

fn listed(variable: &str) -> Vec<String> {
    std::env::var(variable)
        .unwrap_or_default()
        .split(',')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn forbidden() -> Vec<String> {
    listed(FORBIDDEN)
}

fn refusing() -> Vec<String> {
    listed(REFUSES)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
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
