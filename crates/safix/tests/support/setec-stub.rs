//! A `setec` client and the server behind it, in a scratch directory.
//!
//! Its fidelity rests on reading: the server authenticates callers through a
//! tailnet, which no check has. It follows `cmd/setec/setec.go`,
//! `client/setec/client.go` and `docs/api.md` at commit bc168fdb2362 of
//! github.com/tailscale/setec:
//!
//! - `get` writes the active version's bytes and nothing more; an unknown name
//!   exits 1 saying `failed to get secret: not found`, a caller without the
//!   permission `access denied`;
//! - `put` reads standard input to its end, refuses an empty value and, without
//!   `--verbatim`, text with whitespace around it; it prints `Secret saved as
//!   "<name>", version <n>`. A secret's first version is active at once and a
//!   later one is not; the active version's own value is not saved again;
//! - `activate` makes a version the active one.
//!
//! Secrets are the spool's `secrets.json`: each name's active version and every
//! version's bytes. Switches: `denied`, `get` is refused; `lossy`, a new version
//! loses its last byte.

mod spool;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};

use serde::{Deserialize, Serialize};
use spool::{append, fail, switched};

#[derive(Default, Serialize, Deserialize)]
struct Held {
    active: usize,
    versions: Vec<Vec<u8>>,
}

impl Held {
    fn value(&self) -> Option<&Vec<u8>> {
        self.versions.get(self.active.checked_sub(1)?)
    }
}

fn main() {
    let arguments = spool::arguments();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let file = spool::path("secrets.json");
    let mut secrets: BTreeMap<String, Held> = std::fs::read_to_string(&file)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    match words.as_slice() {
        ["-s", _, "get", name] => {
            if switched("denied") {
                fail(1, "Error: failed to get secret: access denied");
            }
            let Some(value) = secrets.get(*name).and_then(Held::value) else {
                fail(1, "Error: failed to get secret: not found");
            };
            let _ = std::io::stdout().write_all(value);
            return;
        }
        ["-s", _, "put", "--verbatim", name] => put(&mut secrets, name),
        ["-s", _, "activate", name, version] => {
            if let Some(held) = secrets.get_mut(*name) {
                held.active = version.parse().unwrap_or_default();
            }
            append("mutations", &format!("activate {name} {version}"));
        }
        _ => fail(2, "safix ran an invocation it never runs"),
    }
    let _ = std::fs::write(file, serde_json::to_string(&secrets).unwrap_or_default());
}

fn put(secrets: &mut BTreeMap<String, Held>, name: &str) {
    let mut value = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut value);
    if value.is_empty() {
        fail(1, "Error: empty secret value");
    }
    eprintln!("Read {} bytes from stdin", value.len());
    let held = secrets.entry(name.to_owned()).or_default();
    if held.value() == Some(&value) {
        println!("Secret saved as \"{name}\", version {}", held.active);
        return;
    }
    if switched("lossy") {
        value.pop();
    }
    held.versions.push(value);
    let version = held.versions.len();
    println!("Secret saved as \"{name}\", version {version}");
    if version == 1 {
        held.active = 1;
    } else {
        println!("  To activate this version, run 'setec activate \"{name}\" {version}'");
    }
    append("mutations", &format!("put {name} {version}"));
}
