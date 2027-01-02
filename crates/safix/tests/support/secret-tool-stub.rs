//! A `secret-tool` whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Against the real tool, not from memory: libsecret 0.21.7's `secret-tool`
//! (nixpkgs `libsecret`), driven against gnome-keyring 50.0 (nixpkgs
//! `gnome-keyring`) on a private session bus, on 2026-12-24, and its
//! `secret-tool(1)` page as that release ships it. What was observed, and what
//! this stand-in therefore answers:
//!
//! - `store --label=<label> <attribute> <value>...` reads the value from
//!   standard input to end of stream, a trailing newline and an empty value
//!   included, exits 0, and updates in place an item whose attributes equal
//!   the given set (the item keeps its object path) rather than adding one; an
//!   item carrying any further attribute is not equal, and a second item is
//!   added beside it. Into a locked collection it exits 1 saying
//!   `secret-tool: Cannot create an item in a locked collection`.
//! - `lookup <attribute> <value>...` writes the first matching item's value as
//!   its bytes, with no newline on a pipe, and exits 0; with no matching item,
//!   and equally with the only matching item locked, it exits 1 and says
//!   nothing. With several matching items it answers one of them, silently.
//! - `search --all <attribute> <value>...` matches every item whose attributes
//!   include the given ones and exits 0, with no match too. Per item, standard
//!   output carries `[<path>]`, `label = `, `secret = ` (absent for a locked
//!   item), `created = `, `modified = ` and `schema = ` lines, and standard
//!   error carries `secret-tool: Cannot get secret of a locked object` for a
//!   locked item and one `attribute.<name> = <value>` line per attribute.
//! - with no session bus at the named address every verb exits 1 saying
//!   `secret-tool: Could not connect: No such file or directory`.
//! - on a session bus where nothing owns `org.freedesktop.secrets` and no
//!   service file provides it, every verb says `secret-tool: The name
//!   org.freedesktop.secrets was not provided by any .service files` and exits
//!   1 (`checks.safix-secret-service-cli`). In one earlier probe against dbus
//!   1.16.2 it said the same and had not exited 5 seconds later; that was not
//!   reproduced, and the `no-service` switch models it, because the adapter's
//!   deadline exists for it.
//!
//! `checks.safix-secret-service-cli` keeps those observations true against the
//! real tool; this file is what the suite drives everywhere else, because it
//! can be asked what it saw.
//!
//! # What it enforces and records
//!
//! It refuses — exits 2 with a message naming the word — any invocation whose
//! argument vector carries a value it holds or a value the test listed in the
//! spool's `forbidden` file, so the channel rule is enforced by the thing safix
//! runs rather than looked for afterwards. It refuses `clear` and `lock`,
//! which safix never runs. It records every argument vector in `argv` and every
//! change to its keyring in `mutations`, so a test can assert that a refused
//! run changed nothing.
//!
//! # Switches, as files in the spool
//!
//! - `locked`: the collection is locked.
//! - `unreachable`: there is no session bus.
//! - `no-service`: the bus has no Secret Service, and the command never ends.
//! - `refuse-store`: `store` fails with the service's own complaint.
//!
//! Three more hold a count, and that many runs of the verb misbehave before
//! the next answers as usual. The real tool does the first two now and then
//! where libsecret is older than 0.21.8 and built with `GnuTLS`. The third was
//! not observed; libsecret notices a secret it decrypted wrongly by the
//! padding alone, so its source allows it.
//!
//! - `failing-transfers`: `store` stores nothing and says the transfer failed.
//! - `silent-lookups`: `lookup` of an item that exists exits 1 saying nothing.
//! - `garbled-lookups`: `lookup` prints other bytes and exits 0.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

/// The directory holding the keyring, the records and the switches.
const SPOOL: &str = "SAFIX_SECRET_TOOL_STUB_SPOOL";

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    append("argv", &arguments.join(" "));
    if spool().join("unreachable").exists() {
        fail(
            1,
            "secret-tool: Could not connect: No such file or directory",
        );
    }
    if spool().join("slow").exists() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if spool().join("no-service").exists()
        || (spool().join("silent-middle").exists()
            && arguments.last().is_some_and(|name| name == "token-100"))
    {
        eprintln!(
            "secret-tool: The name org.freedesktop.secrets was not provided by any .service files"
        );
        loop {
            std::thread::park();
        }
    }
    refuse_a_value_in_argv(&arguments);
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["store", label, rest @ ..] if label.starts_with("--label=") => {
            store(label.trim_start_matches("--label="), rest);
        }
        ["lookup", rest @ ..] => lookup(rest),
        ["search", "--all", rest @ ..] => search(rest),
        ["clear" | "lock", ..] => fail(2, "safix ran a verb it never runs"),
        _ => fail(
            2,
            "usage: secret-tool store --label='label' attribute value ...",
        ),
    }
}

/// One item: its label, its attributes and its value, hex-encoded.
type Item = (String, BTreeMap<String, String>, String);

fn keyring() -> Vec<Item> {
    std::fs::read_to_string(spool().join("keyring.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<Item>>(&text).ok())
        .unwrap_or_default()
}

fn save(items: &[Item]) {
    let text = serde_json::to_string(items).unwrap_or_default();
    let _ = std::fs::write(spool().join("keyring.json"), text);
}

fn attributes(rest: &[&str]) -> BTreeMap<String, String> {
    if rest.is_empty() || !rest.len().is_multiple_of(2) {
        fail(2, "secret-tool: must specify attribute and value pairs");
    }
    rest.chunks(2)
        .filter_map(|pair| match pair {
            [name, value] => Some(((*name).to_owned(), (*value).to_owned())),
            _ => None,
        })
        .collect()
}

fn matches(item: &Item, wanted: &BTreeMap<String, String>) -> bool {
    wanted
        .iter()
        .all(|(name, value)| item.1.get(name) == Some(value))
}

fn store(label: &str, rest: &[&str]) {
    let wanted = attributes(rest);
    let mut value = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut value);
    if spool().join("locked").exists() {
        fail(
            1,
            "secret-tool: Cannot create an item in a locked collection",
        );
    }
    if spool().join("refuse-store").exists() {
        fail(
            1,
            "secret-tool: The secret service refused to store the item",
        );
    }
    if spend("failing-transfers") {
        fail(
            1,
            "secret-tool: Couldn't create item: The secret was transferred or encrypted in \
             an invalid way.",
        );
    }
    let mut items = keyring();
    let encoded = hex(&value);
    match items.iter_mut().find(|item| item.1 == wanted) {
        Some(item) => {
            label.clone_into(&mut item.0);
            item.2 = encoded;
        }
        None => items.push((label.to_owned(), wanted.clone(), encoded)),
    }
    save(&items);
    append("mutations", &format!("store {}", rest.join(" ")));
}

fn lookup(rest: &[&str]) {
    let wanted = attributes(rest);
    if spool().join("locked").exists() {
        std::process::exit(1);
    }
    let Some(item) = keyring().into_iter().find(|item| matches(item, &wanted)) else {
        std::process::exit(1);
    };
    if spend("silent-lookups") {
        std::process::exit(1);
    }
    if spend("garbled-lookups") {
        let _ = std::io::stdout().write_all(b"\x9c\x01garbled");
        std::process::exit(0);
    }
    let _ = std::io::stdout().write_all(&unhex(&item.2));
    std::process::exit(0);
}

fn search(rest: &[&str]) {
    let wanted = attributes(rest);
    let locked = spool().join("locked").exists();
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    for (at, item) in keyring().iter().enumerate() {
        if !matches(item, &wanted) {
            continue;
        }
        let _ = writeln!(out, "[/{}]", at.saturating_add(1));
        let _ = writeln!(out, "label = {}", item.0);
        if locked {
            let _ = writeln!(err, "secret-tool: Cannot get secret of a locked object");
        } else {
            let _ = out.write_all(b"secret = ");
            let _ = out.write_all(&unhex(&item.2));
            let _ = out.write_all(b"\n");
        }
        let _ = writeln!(out, "created = 2026-12-24 02:01:36");
        let _ = writeln!(out, "modified = 2026-12-24 02:01:36");
        let _ = writeln!(out, "schema = org.freedesktop.Secret.Generic");
        for (name, value) in &item.1 {
            let _ = writeln!(err, "attribute.{name} = {value}");
        }
    }
    std::process::exit(0);
}

fn refuse_a_value_in_argv(arguments: &[String]) {
    let mut held: Vec<String> = keyring()
        .iter()
        .map(|item| String::from_utf8_lossy(&unhex(&item.2)).into_owned())
        .collect();
    if let Ok(text) = std::fs::read_to_string(spool().join("forbidden")) {
        held.extend(text.lines().map(str::to_owned));
    }
    for word in arguments {
        for value in &held {
            if value.len() >= 4 && word.contains(value.as_str()) {
                fail(2, &format!("the argument vector carries a value: {word}"));
            }
        }
    }
}

/// Whether a counted switch has a run left, which this takes.
fn spend(name: &str) -> bool {
    let path = spool().join(name);
    let left = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .unwrap_or_default();
    let Some(rest) = left.checked_sub(1) else {
        return false;
    };
    let _ = std::fs::write(&path, rest.to_string());
    true
}

fn spool() -> PathBuf {
    std::env::var_os(SPOOL).map_or_else(
        || fail(2, "SAFIX_SECRET_TOOL_STUB_SPOOL is unset"),
        PathBuf::from,
    )
}

fn append(name: &str, line: &str) {
    let spool = spool();
    let _ = std::fs::create_dir_all(&spool);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(spool.join(name))
    {
        let _ = writeln!(file, "{line}");
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = std::fmt::Write::write_fmt(&mut text, format_args!("{byte:02x}"));
    }
    text
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn fail(code: i32, message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(code);
}
