//! A `gopass` and a `passage` whose behaviour is asserted rather than assumed.
//!
//! # How its fidelity was established
//!
//! Against the real tools, on 2026-12-25: gopass 1.17.4 over a gpg store with a
//! key made for it, and passage 1.7.4a2 (nixpkgs `passage`) over an age store
//! likewise, and passage's own script. `checks.safix-pass-tree-cli` keeps the
//! observations true by driving both real tools; this stand-in is what the suite
//! runs where a test has to ask what the tool was handed, or needs a state the
//! real one is not easily put in. What was observed, and what it answers:
//!
//! - `gopass ls --flat` prints one entry per line and exits 0; with no store
//!   initialised it exits 6 saying `password-store is not initialized. Try
//!   'gopass init'`.
//! - `gopass show --noparsing <path>` prints the entry, a newline added where it
//!   had none; a folder prints its listing and exits 0; an absent entry exits 11
//!   saying `entry is not in the password store`; one that does not decrypt
//!   exits 11 with gpg's words and `failed to decrypt`.
//! - `gopass insert --force <path>` reads standard input to its end, stores
//!   `\r\n` as `\n` and adds a closing newline where there is none.
//! - `passage show <path>` prints the entry's bytes; a folder prints its listing
//!   and exits 0; an absent entry exits 1 saying `Error: <path> is not in the
//!   password store.`; one no identity opens exits 1 with age's words.
//! - `passage insert --multiline --force <path>` announces itself on standard
//!   output, reads standard input to its end and stores the bytes unchanged.
//!
//! # What it enforces and records
//!
//! It exits 2 on an argument vector or environment carrying a word the spool's
//! `forbidden` file lists, on `rm`, `delete`, `edit`, `generate`, `init` and
//! `git`, and on an `insert` without `--force`, which would ask a question. It
//! records every argument vector in `argv` and every stored entry in
//! `mutations`.
//!
//! # Switches, as files in the spool
//!
//! - `uninitialized`: gopass has no store.
//! - `locked`: no entry decrypts.
//! - `refuse-insert`: `insert` fails.
//! - `lossy`: `insert` stores one byte fewer than it was given.

mod spool;

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use spool::{append, fail, switched};

/// Which tool this is.
const AS: &str = "SAFIX_PASS_TREE_STUB_AS";

fn main() {
    let arguments = spool::arguments();
    let gopass = match std::env::var(AS).as_deref() {
        Ok("gopass") => true,
        Ok("passage") => false,
        _ => fail(2, "SAFIX_PASS_TREE_STUB_AS names neither tool"),
    };
    let root = if gopass {
        spool::path("gopass-store")
    } else {
        std::env::var_os("PASSAGE_DIR")
            .map_or_else(|| fail(2, "PASSAGE_DIR is unset"), PathBuf::from)
    };
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match (gopass, words.as_slice()) {
        (true, ["ls", "--flat"]) => {
            if switched("uninitialized") {
                fail(6, "password-store is not initialized. Try 'gopass init'");
            }
            let mut names = BTreeSet::new();
            walk(&root, &root, &mut names);
            for name in names {
                println!("{name}");
            }
        }
        (true, ["show", "--noparsing", "--nofuzzysearch", "--unsafe", path])
        | (false, ["show", path]) => show(gopass, &root, path),
        (true, ["insert", "--force", path])
        | (false, ["insert", "--multiline", "--force", path]) => insert(gopass, &root, path),
        _ => fail(2, "safix ran an invocation it never runs"),
    }
}

fn file(root: &Path, path: &str) -> PathBuf {
    root.join(format!("{path}.age"))
}

fn show(gopass: bool, root: &Path, path: &str) {
    let Ok(mut held) = std::fs::read(file(root, path)) else {
        if root.join(path).is_dir() {
            println!("{path}/");
            return;
        }
        if gopass {
            fail(
                11,
                &format!(
                    "failed to retrieve secret \"{path}\": entry is not in the password store"
                ),
            );
        }
        fail(1, &format!("Error: {path} is not in the password store."));
    };
    if switched("locked") {
        if gopass {
            fail(
                11,
                &format!(
                    "gpg: decryption failed: No secret key\n\
                     failed to retrieve secret \"{path}\": failed to decrypt"
                ),
            );
        }
        fail(1, "age: error: no identity matched any of the recipients");
    }
    if gopass && !held.ends_with(b"\n") {
        held.push(b'\n');
    }
    let _ = std::io::stdout().write_all(&held);
}

fn insert(gopass: bool, root: &Path, path: &str) {
    let mut body = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut body);
    if switched("refuse-insert") {
        fail(1, "Error: the store refused the entry");
    }
    if gopass {
        let text = String::from_utf8_lossy(&body).replace("\r\n", "\n");
        body = text.into_bytes();
        if !body.ends_with(b"\n") {
            body.push(b'\n');
        }
    } else {
        println!("Enter contents of {path} and press Ctrl+D when finished:\n");
    }
    if switched("lossy") {
        body.remove(0);
    }
    let file = file(root, path);
    if let Some(parent) = file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(file, body);
    append("mutations", path);
}

fn walk(root: &Path, here: &Path, names: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(here).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(root, &path, names);
        } else if let Some(name) = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .and_then(|name| name.strip_suffix(".age"))
        {
            names.insert(name.to_owned());
        }
    }
}
