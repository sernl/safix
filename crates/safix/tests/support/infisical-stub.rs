//! An Infisical client whose behaviour is asserted rather than assumed.
//!
//! # Where its fidelity comes from
//!
//! The verbs, their flags and defaults, the order the token variables are read
//! in, the formats `--file` takes and what each verb prints are those of
//! infisical 0.44.2, read in its source
//! (<https://github.com/Infisical/cli/tree/v0.44.2>: `packages/cmd/secrets.go`,
//! `packages/cmd/folder.go`, `packages/util/secrets.go`,
//! `packages/util/helper.go`, `packages/util/auth.go`) on 2026-12-25. The
//! packaged 0.44.2 was then run with the vectors safix sends against a loopback
//! stand-in for the API, which is where the login it starts without a token,
//! the refused-token answer, the empty answer for an absent secret, and the
//! exact arrival of an escaped YAML scalar come from. The server's own trimming
//! and its mask for a value the token may not read are Infisical v0.167.31's
//! source (`backend/src/server/routes/v3/deprecated-secret-router.ts`,
//! `backend/src/services/secret/secret-fns.ts`). No server was observed.
//!
//! # What it enforces rather than records
//!
//! - An invocation whose argument vector or environment carries a value it
//!   holds, or a line of the spool's `forbidden` file, fails.
//! - `secrets set` takes no positional value, and its `--file` has to be a link
//!   to `/dev/stdin`, in a directory only its owner can enter: a file holding
//!   the value on disk fails.
//! - An invocation that does not name the declared instance, project,
//!   environment and folder fails, and so does any verb but the four safix
//!   runs: nothing here deletes.
//!
//! # Switches
//!
//! - `SAFIX_INFISICAL_STUB_REFUSES_TOKEN=<message>`: the instance refuses the
//!   token with that message.
//! - `SAFIX_INFISICAL_STUB_MOVES=<name>=<value>`: after the first read of the
//!   name, another writer sets it to that value.
//! - `SAFIX_INFISICAL_STUB_REFUSES_WRITES`: the identity may only read.
//! - `SAFIX_INFISICAL_STUB_HOLDS_A_WRITE`: a write puts its process id in
//!   the spool's `holding`, and then waits to be killed.
//! - `SAFIX_INFISICAL_STUB_UPPERCASES`: the server stores a value changed.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

const SPOOL: &str = "SAFIX_INFISICAL_STUB_SPOOL";

/// What the server returns for a value the token may not read.
const HIDDEN: &str = "<hidden-by-infisical>";

/// A shared secret, and the personal override that shadows it by default.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Held {
    value: String,
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    personal: Option<String>,
}

type Folder = BTreeMap<String, Held>;

struct Flags(BTreeMap<String, String>);

impl Flags {
    fn value(&self, flag: &str) -> &str {
        self.0.get(flag).map_or("", String::as_str)
    }

    /// A boolean flag the client defaults to on.
    fn on(&self, flag: &str) -> bool {
        self.value(flag) != "false"
    }
}

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    refuse_a_value_in_argv_or_environment(&arguments);
    let mut words = Vec::new();
    let mut flags = BTreeMap::new();
    let mut rest = arguments.iter();
    while let Some(word) = rest.next() {
        if let Some((flag, value)) = word.split_once('=').filter(|_| word.starts_with("--")) {
            flags.insert(flag.to_owned(), value.to_owned());
        } else if ["--plain", "--silent"].contains(&word.as_str()) {
            flags.insert(word.clone(), String::from("true"));
        } else if word.starts_with("--") {
            flags.insert(word.clone(), rest.next().cloned().unwrap_or_default());
        } else {
            words.push(word.as_str());
        }
    }
    let flags = Flags(flags);
    for (flag, declared) in [
        ("--domain", "https://infisical.example.com"),
        ("--projectId", "p-1"),
        ("--env", "prod"),
        ("--path", "/backend"),
    ] {
        if flags.value(flag) != declared {
            fail(&format!(
                "(stub) this invocation names no {flag} {declared}"
            ));
        }
    }
    if named("INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN")
        .or_else(|| named("INFISICAL_TOKEN"))
        .is_none()
    {
        record("logins", "login");
        fail("INF No valid login session found, triggering login flow");
    }
    if let Some(message) = named("SAFIX_INFISICAL_STUB_REFUSES_TOKEN") {
        let status = if message == "Token missing" {
            "401 Unauthorized"
        } else {
            "403 Forbidden"
        };
        fail(&format!("Response Code: {status}\nMessage: {message}"));
    }
    match words.as_slice() {
        ["secrets", "folders", "get"] => print!("[]"),
        ["secrets"] if flags.value("--output") == "json" => {
            let listed: Vec<serde_json::Value> = load()
                .iter()
                .map(|(name, held)| {
                    serde_json::json!({ "secretKey": name, "secretValue": shown(held, &flags) })
                })
                .collect();
            if listed.is_empty() {
                print!("null");
            } else {
                print!("{}", serde_json::json!(listed));
            }
        }
        ["secrets", "get", name] if flags.value("--plain") == "true" => {
            let mut folder = load();
            if let Some(held) = folder.get(*name) {
                let mut text = shown(held, &flags);
                if flags.on("--expand") {
                    for (other, held) in &folder {
                        text = text.replace(&format!("${{{other}}}"), &held.value);
                    }
                }
                println!("{text}");
            }
            moves(name, &mut folder);
        }
        ["secrets", "set"] if flags.value("--type") == "shared" => set(&flags),
        words => fail(&format!(
            "(stub) safix never runs `infisical {}`",
            words.join(" ")
        )),
    }
    let _ = std::io::stdout().flush();
    std::process::exit(0);
}

fn shown(held: &Held, flags: &Flags) -> String {
    if held.hidden {
        return HIDDEN.to_owned();
    }
    held.personal
        .clone()
        .filter(|_| flags.on("--secret-overriding"))
        .unwrap_or_else(|| held.value.clone())
}

/// The other writer, once.
fn moves(name: &str, folder: &mut Folder) {
    let Some(rule) = named("SAFIX_INFISICAL_STUB_MOVES") else {
        return;
    };
    let done = spool().join("moved");
    if let Some((moved, value)) = rule.split_once('=')
        && moved == name
        && !done.exists()
    {
        let _ = std::fs::write(done, "");
        put(folder, name, value.to_owned());
    }
}

fn set(flags: &Flags) {
    let file = Path::new(flags.value("--file"));
    if std::fs::read_link(file).ok().as_deref() != Some(Path::new("/dev/stdin")) {
        fail("(stub) safix passes a value only on standard input, and --file is not a link to it");
    }
    let private = file
        .parent()
        .and_then(|directory| std::fs::metadata(directory).ok())
        .is_some_and(|directory| directory.permissions().mode() & 0o777 == 0o700);
    if !private {
        fail("(stub) the link --file names is in a directory others can enter");
    }
    if named("SAFIX_INFISICAL_STUB_HOLDS_A_WRITE").is_some() {
        record("holding", &std::process::id().to_string());
        std::thread::sleep(std::time::Duration::from_secs(300));
    }
    let Ok(text) = std::fs::read_to_string(file) else {
        fail("unable to process file");
    };
    let (name, value) = if file.extension().is_some_and(|kind| kind == "yaml") {
        yaml(&text)
    } else {
        dotenv(&text)
    };
    if value.trim().is_empty() {
        fail(&format!("Secret key '{name}' has an empty value"));
    }
    if named("SAFIX_INFISICAL_STUB_REFUSES_WRITES").is_some() {
        fail("Response Code: 403 Forbidden\nMessage: You are not allowed to create on secrets");
    }
    let mut stored = value.trim().to_owned();
    if value.ends_with('\n') {
        stored.push('\n');
    }
    if named("SAFIX_INFISICAL_STUB_UPPERCASES").is_some() {
        stored = stored.to_uppercase();
    }
    put(&mut load(), &name, stored);
    record("writes", &name);
    println!("│ {name} │ ****** │ SECRET CREATED │");
}

/// The one shape of document safix sends: a mapping of one double-quoted key
/// to one double-quoted scalar on one line. A raw line break or a character
/// outside printable ASCII is refused rather than folded, and only the escapes
/// YAML 1.2 section 5.7 gives a meaning safix uses are read.
fn yaml(text: &str) -> (String, String) {
    let malformed = || -> ! { fail("error parsing secrets: failed to parse YAML file") };
    let Some((name, scalar)) = text
        .strip_suffix("\"\n")
        .and_then(|text| text.strip_prefix('"'))
        .and_then(|text| text.split_once("\": \""))
    else {
        malformed();
    };
    let mut value = String::new();
    let mut characters = scalar.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => match characters.next() {
                Some(quoted @ ('"' | '\\')) => value.push(quoted),
                Some('U') => {
                    let digits: String = characters.by_ref().take(8).collect();
                    let Some(escaped) = u32::from_str_radix(&digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                    else {
                        malformed();
                    };
                    value.push(escaped);
                }
                _ => malformed(),
            },
            ' '..='~' if character != '"' => value.push(character),
            _ => malformed(),
        }
    }
    (name.to_owned(), value)
}

/// The client's own dotenv reading, of one line.
fn dotenv(text: &str) -> (String, String) {
    let mut last = None;
    for line in text.split('\n').map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            fail("error parsing secrets: invalid format, expected key=value in line");
        };
        last = Some((name.trim().to_owned(), value.trim().to_owned()));
    }
    last.unwrap_or_else(|| fail("no valid secrets found in the file"))
}

fn load() -> Folder {
    std::fs::read_to_string(spool().join("held.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn put(folder: &mut Folder, name: &str, value: String) {
    let personal = folder.get(name).and_then(|held| held.personal.clone());
    folder.insert(
        name.to_owned(),
        Held {
            value,
            hidden: false,
            personal,
        },
    );
    let _ = std::fs::write(
        spool().join("held.json"),
        serde_json::json!(folder).to_string(),
    );
}

fn refuse_a_value_in_argv_or_environment(arguments: &[String]) {
    let mut forbidden: Vec<String> = load().into_values().map(|held| held.value).collect();
    forbidden.push(std::fs::read_to_string(spool().join("forbidden")).unwrap_or_default());
    // The stub's own switches name another writer's value on purpose.
    let environment = std::env::vars()
        .filter(|(name, _)| !name.starts_with("SAFIX_INFISICAL_STUB_"))
        .map(|(_, value)| value);
    for word in arguments.iter().cloned().chain(environment) {
        if forbidden
            .iter()
            .flat_map(|value| value.lines())
            .any(|line| line.len() >= 4 && word.contains(line))
        {
            fail("(stub) an argument or environment variable carries a value");
        }
    }
}

fn spool() -> PathBuf {
    let Some(spool) = named(SPOOL) else {
        fail(&format!("(stub) {SPOOL} names no directory"));
    };
    let _ = std::fs::create_dir_all(&spool);
    PathBuf::from(spool)
}

fn named(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())
}

fn record(name: &str, line: &str) {
    let path = spool().join(name);
    let mut lines = std::fs::read_to_string(&path).unwrap_or_default();
    lines.push_str(line);
    lines.push('\n');
    let _ = std::fs::write(path, lines);
}

fn fail(message: &str) -> ! {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{message}\n").as_bytes());
    std::process::exit(1);
}
