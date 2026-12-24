//! A Proton Pass command whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! The command surface is the `--help` of `pass-cli` 2.5.1, the version
//! nixpkgs packages, run on 2026-12-24 with no account: `item update` offers
//! only `--field <FIELDS>  Field to update in format field_name=field_value`,
//! `item create login` offers `--from-template <FROM_TEMPLATE>  Path to
//! template file, or '-' for stdin`, `item view` offers `--field` and
//! `--output json`, and `item list` offers `--filter-state` and `--output
//! json`. The same binary, with no session, answered `info`, `item view` and
//! `item create login --get-template` on standard error with
//! `Error: This operation requires an authenticated client` and exit status
//! one, which is what this stub prints when signed out.
//!
//! What needs an account was not observed and is taken from the published
//! reference (<https://protonpass.github.io/pass-cli/commands/item/>, for
//! 2.8.2) and the shapes secretspec 0.22.0's provider parses: the listing
//! `{"items":[{"id","share_id","title","item_type"}]}` of pass-cli 2.0.3 and
//! later, the login template `{"title","username","email","password","urls"}`,
//! one field's raw value and a newline from `item view --field`, and the
//! wordings `No item found` and `Field does not exist`.
//!
//! # What makes it an instrument
//!
//! It exits non-zero, naming the word, when any word named in
//! `SAFIX_PROTON_PASS_STUB_FORBIDDEN` appears in its argument vector or its
//! environment. It refuses `item update`, `item delete`, `item trash`,
//! `item move`, `login` and `logout` outright, recording each, so a test reads
//! one file to assert that no existing item was changed and nothing was
//! deleted.
//!
//! # What it records
//!
//! One line per invocation in `argv`, `env`, `stdin` (hex) and `exit`, and a
//! line in `mutations` for every item it created.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use serde_json::{Value, json};

/// Where the vaults, the spool and the switches live.
const SPOOL: &str = "SAFIX_PROTON_PASS_STUB_SPOOL";
/// No session.
const SIGNED_OUT: &str = "SAFIX_PROTON_PASS_STUB_SIGNED_OUT";
/// A comma-separated list of words that may appear in no argument vector and
/// no environment.
const FORBIDDEN: &str = "SAFIX_PROTON_PASS_STUB_FORBIDDEN";

const UNAUTHENTICATED: &str = "Error: This operation requires an authenticated client";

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
    if let [verb @ ("login" | "logout"), ..] = words.as_slice() {
        record("exit", &format!("forbidden-{verb}"));
        refuse(&format!("safix never runs `pass-cli {verb}`"));
    }
    if let [
        "item",
        verb @ ("update" | "delete" | "trash" | "move" | "share" | "untrash"),
        ..,
    ] = words.as_slice()
    {
        record("exit", &format!("forbidden-item-{verb}"));
        refuse(&format!("safix never runs `pass-cli item {verb}`"));
    }
    if std::env::var_os(SIGNED_OUT).is_some() {
        record("exit", "signed-out");
        refuse(UNAUTHENTICATED);
    }
    match words.as_slice() {
        ["info"] => {
            record("exit", "0");
            println!("User: operator@example.invalid");
            std::process::exit(0);
        }
        ["item", "list", vault, rest @ ..] => list(vault, rest),
        ["item", "view", rest @ ..] => view(rest),
        ["item", "create", "login", rest @ ..] => create(rest),
        other => {
            record("exit", "unknown");
            refuse(&format!("unexpected invocation: {}", other.join(" ")));
        }
    }
}

/// `item list <vault> --filter-state active --output json`.
fn list(vault: &str, rest: &[&str]) -> ! {
    if rest != ["--filter-state", "active", "--output", "json"] {
        record("exit", "list-flags");
        refuse("item list was not asked for active items as JSON");
    }
    let vaults = load();
    let Some(items) = vaults.get(vault) else {
        record("exit", "no-vault");
        refuse("Error: Vault not found");
    };
    let listed: Vec<Value> = items
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| at(item, "state").as_str().unwrap_or("active") == "active")
        .map(|item| {
            json!({
                "id": at(item, "id"),
                "share_id": vault,
                "title": at(item, "title"),
                "item_type": "login",
            })
        })
        .collect();
    record("exit", "0");
    println!("{}", json!({ "items": listed }));
    std::process::exit(0);
}

/// `item view --vault-name <v> --item-title <t> --field <f>`.
fn view(rest: &[&str]) -> ! {
    let [
        "--vault-name",
        vault,
        "--item-title",
        title,
        "--field",
        field,
    ] = rest
    else {
        record("exit", "view-flags");
        refuse("item view was not asked for one field of a titled item in a named vault");
    };
    let vaults = load();
    let item = vaults
        .get(*vault)
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| at(item, "title").as_str() == Some(*title))
        });
    let Some(item) = item else {
        record("exit", "no-item");
        refuse("Error: No item found");
    };
    let held = match *field {
        "password" | "username" | "email" | "note" => at(item, field).as_str().map(str::to_owned),
        "url" => at(item, "urls")
            .as_array()
            .and_then(|urls| urls.first())
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    let Some(held) = held else {
        record("exit", "no-field");
        refuse("Error: Field does not exist");
    };
    record("exit", "0");
    println!("{held}");
    std::process::exit(0);
}

/// `item create login --vault-name <v> --from-template -`, the template on
/// standard input.
fn create(rest: &[&str]) -> ! {
    let ["--vault-name", vault, "--from-template", "-"] = rest else {
        record("exit", "create-flags");
        refuse("item create login was not given a template on standard input");
    };
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    record("stdin", &hex(&input));
    let Ok(template) = serde_json::from_slice::<Value>(&input) else {
        record("exit", "bad-template");
        refuse("Error: Invalid template");
    };
    let mut vaults = load();
    let Some(items) = vaults.get_mut(*vault).and_then(Value::as_array_mut) else {
        record("exit", "no-vault");
        refuse("Error: Vault not found");
    };
    let id = format!("item-{}", items.len().saturating_add(1));
    let title = at(&template, "title")
        .as_str()
        .unwrap_or_default()
        .to_owned();
    items.push(json!({
        "id": id,
        "title": title,
        "username": at(&template, "username"),
        "password": at(&template, "password"),
        "urls": at(&template, "urls"),
        "state": "active",
    }));
    save(&vaults);
    record("mutations", &format!("create {vault}/{title}"));
    record("exit", "0");
    println!("{id}");
    std::process::exit(0);
}

fn spool() -> PathBuf {
    PathBuf::from(std::env::var_os(SPOOL).unwrap_or_else(|| {
        eprintln!("the pass-cli stub needs {SPOOL}");
        std::process::exit(70);
    }))
}

fn load() -> BTreeMap<String, Value> {
    std::fs::read_to_string(spool().join("vaults.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save(vaults: &BTreeMap<String, Value>) {
    let _ = std::fs::write(
        spool().join("vaults.json"),
        serde_json::to_string_pretty(vaults).unwrap_or_default(),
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
