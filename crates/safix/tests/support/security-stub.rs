//! A macOS `security` holding generic password items in a scratch directory.
//!
//! Its fidelity rests on reading, not on running: no machine of this repository
//! runs macOS. It follows security(1), dated January 17, 2024, and the source of
//! `SecurityTool` in Apple's Security-61901.120.67 (`security.c`, `readline.c`,
//! `keychain_add.c`, `keychain_find.c`, `keychain_utilities.c`), whose rules it
//! restates:
//!
//! - `-i` reads commands from standard input, one per line, at most 4095 bytes at
//!   a time, the rest of a longer line being the next command; quotes group and a
//!   backslash keeps the byte after it; a failing command prints `<command>:
//!   returned <status>` and the last status is the exit status;
//! - `add-generic-password -U` updates the item whose label, service and account
//!   all match, and otherwise adds one, which fails with status 45 where the
//!   service and account are taken;
//! - `find-generic-password -g` prints the attributes on standard output and the
//!   password on standard error, in quotes where every byte is printable and no
//!   backslash, and in hexadecimal after `0x` otherwise; an absent item is
//!   status 44.
//!
//! Items are the spool's `items.json`. Switches: `locked`, no item is readable;
//! `lossy`, an added item loses its last byte.

mod spool;

use std::fmt::Write as _;
use std::io::Read as _;

use serde::{Deserialize, Serialize};
use spool::{append, fail, switched};

const LINE: usize = 4095;

#[derive(Serialize, Deserialize)]
struct Item {
    account: String,
    service: String,
    label: String,
    keychain: String,
    password: Vec<u8>,
}

impl Item {
    fn is_at(&self, account: &str, service: &str, keychain: &str) -> bool {
        self.account == account && self.service == service && self.keychain == keychain
    }
}

fn main() {
    let arguments = spool::arguments();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["-i"] => interactive(),
        [
            "find-generic-password",
            "-a",
            account,
            "-s",
            service,
            "-g",
            keychain,
        ] => {
            find(account, service, keychain);
        }
        _ => fail(2, "safix ran an invocation it never runs"),
    }
}

fn find(account: &str, service: &str, keychain: &str) {
    if switched("locked") {
        fail(
            36,
            "security: SecKeychainItemCopyContent: User interaction is not allowed.",
        );
    }
    let Some(item) = items()
        .into_iter()
        .find(|item| item.is_at(account, service, keychain))
    else {
        fail(
            44,
            "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.",
        );
    };
    println!("keychain: \"{keychain}\"");
    let bytes = item.password;
    let plain = |byte: &u8| (b' '..=b'~').contains(byte) && *byte != b'\\';
    let mut line = String::from("password: ");
    if !bytes.iter().all(plain) {
        line.push_str("0x");
        for byte in &bytes {
            let _ = write!(line, "{byte:02X}");
        }
        line.push(' ');
    }
    if bytes.iter().any(plain) {
        if !bytes.iter().all(plain) {
            line.push(' ');
        }
        line.push('"');
        for byte in &bytes {
            if plain(byte) {
                line.push(char::from(*byte));
            } else {
                let _ = write!(line, "\\{byte:03o}");
            }
        }
        line.push('"');
    }
    eprintln!("{line}");
}

fn interactive() {
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    let mut status = 0;
    for line in input
        .split(|byte| *byte == b'\n')
        .flat_map(|line| line.chunks(LINE))
        .filter(|line| !line.is_empty())
    {
        let words = split(&String::from_utf8_lossy(line));
        status = add(&words);
        if status != 0 {
            eprintln!(
                "{}: returned {status}",
                words.first().map_or("", String::as_str)
            );
        }
    }
    std::process::exit(status);
}

fn split(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match (letter, quote) {
            ('\\', _) => word.get_or_insert_default().extend(letters.next()),
            (letter, Some(open)) if letter == open => {
                words.extend(word.take());
                quote = None;
            }
            ('"' | '\'', None) if word.is_none() => {
                word = Some(String::new());
                quote = Some(letter);
            }
            (letter, None) if letter.is_whitespace() => words.extend(word.take()),
            (letter, _) => word.get_or_insert_default().push(letter),
        }
    }
    words.extend(word);
    words
}

fn add(words: &[String]) -> i32 {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let [
        "add-generic-password",
        "-U",
        "-a",
        account,
        "-s",
        service,
        "-l",
        label,
        "-X",
        hex,
        keychain,
    ] = words.as_slice()
    else {
        return 2;
    };
    let mut password: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    if switched("lossy") {
        password.pop();
    }
    let mut items = items();
    match items
        .iter_mut()
        .find(|item| item.is_at(account, service, keychain))
    {
        Some(item) if item.label == *label => item.password = password,
        Some(_) => {
            eprintln!(
                "security: SecKeychainItemCreateFromContent ({keychain}): The specified item already exists in the keychain."
            );
            return 45;
        }
        None => items.push(Item {
            account: (*account).to_owned(),
            service: (*service).to_owned(),
            label: (*label).to_owned(),
            keychain: (*keychain).to_owned(),
            password,
        }),
    }
    let _ = std::fs::write(
        spool::path("items.json"),
        serde_json::to_string(&items).unwrap_or_default(),
    );
    append("mutations", service);
    0
}

fn items() -> Vec<Item> {
    std::fs::read_to_string(spool::path("items.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}
