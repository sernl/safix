//! A Dashlane command whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Read in the source of the Dashlane CLI at 6.2652.0
//! (<https://github.com/Dashlane/dashlane-cli>, commit ba26207):
//! `src/command-handlers/status.ts` for the `Logged in: Yes|No`, `Login:` and
//! `Locked: Yes|No` lines; `src/command-handlers/passwords.ts` for
//! `password --output json` printing every matching credential as one JSON
//! array, its keys lower-camel-cased (`title`, `login`, `password`, `url`,
//! `note`, `id`); `src/utils/filterCredentials.ts` for a `title=<t>` filter
//! matching every credential whose title contains `<t>` ignoring case; and
//! `src/commands/index.ts` for the absence of any command that writes a
//! credential. Nothing was observed against the real tool: it needs a Dashlane
//! account and has no offline double.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_DCLI_STUB_FORBIDDEN` appears in its argument vector or its
//! environment, and it refuses every command but `status`, `sync` and
//! `password`, recording each, so a test reads one file to assert that safix
//! asked Dashlane nothing but reads.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env` and `exit`.

use std::io::Write as _;
use std::path::PathBuf;

use serde_json::Value;

/// Where the vault, the spool and the switches live.
const SPOOL: &str = "SAFIX_DCLI_STUB_SPOOL";
/// Nobody is logged in.
const SIGNED_OUT: &str = "SAFIX_DCLI_STUB_SIGNED_OUT";
/// The master password is not saved, so every read would ask for it.
const LOCKED: &str = "SAFIX_DCLI_STUB_LOCKED";
/// `sync` cannot reach Dashlane.
const SYNC_FAILS: &str = "SAFIX_DCLI_STUB_SYNC_FAILS";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_DCLI_STUB_FORBIDDEN";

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
        ["status"] => status(),
        ["sync"] => sync(),
        ["password", "--output", "json", filters @ ..] => password(filters),
        other => {
            record("exit", "forbidden");
            refuse(&format!("safix never runs `dcli {}`", other.join(" ")));
        }
    }
}

fn status() -> ! {
    record("exit", "0");
    if std::env::var_os(SIGNED_OUT).is_some() {
        println!("Logged in: No");
    } else {
        println!("Logged in: Yes");
        println!("Login: operator@example.invalid");
        let locked = if std::env::var_os(LOCKED).is_some() {
            "Yes"
        } else {
            "No"
        };
        println!("Locked: {locked}");
    }
    std::process::exit(0);
}

fn sync() -> ! {
    if std::env::var_os(SYNC_FAILS).is_some() {
        record("exit", "sync-failed");
        refuse("error: Unable to reach Dashlane");
    }
    record("exit", "0");
    println!("Successfully synced");
    std::process::exit(0);
}

/// `password --output json [title=<t>]`.
fn password(filters: &[&str]) -> ! {
    let vault = load();
    let wanted = match filters {
        [] => None,
        [filter] => {
            let Some(("title", value)) = filter.split_once('=') else {
                record("exit", "filter");
                refuse("safix filters by title only");
            };
            Some(value.to_lowercase())
        }
        _ => {
            record("exit", "filter");
            refuse("safix passes at most one filter");
        }
    };
    let found: Vec<&Value> = vault
        .iter()
        .filter(|credential| match &wanted {
            None => true,
            Some(value) => at(credential, "title")
                .as_str()
                .is_some_and(|title| title.to_lowercase().contains(value)),
        })
        .collect();
    record("exit", "0");
    println!("{}", serde_json::to_string(&found).unwrap_or_default());
    std::process::exit(0);
}

fn load() -> Vec<Value> {
    let spool = PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the dcli stub needs {SPOOL}");
        std::process::exit(70);
    }));
    std::fs::read_to_string(spool.join("credentials.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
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
