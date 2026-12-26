//! A Doppler client whose behaviour is asserted rather than assumed.
//!
//! # Where its fidelity comes from
//!
//! The verbs, their flags, the JSON they print and the refusals are those of
//! doppler 3.77.1, read in its source
//! (<https://github.com/DopplerHQ/cli/tree/3.77.1>: `pkg/cmd/secrets.go`,
//! `pkg/cmd/configs.go`, `pkg/printer/enclave.go`, `pkg/utils/log.go`) on
//! 2026-12-25. The packaged 3.77.1 was then run with the vectors safix sends
//! against a loopback stand-in for the API, which is where the missing-token
//! and refused-token answers, `{}` for an absent secret, the joining of lines
//! and the refusal of a 65536-byte line come from. The service itself is
//! unobserved: how it stores a value, checks a name and answers a service
//! token is modelled here from <https://docs.doppler.com>.
//!
//! # What it enforces rather than records
//!
//! - An invocation whose argument vector or environment carries a value it
//!   holds, or a line of the spool's `forbidden` file, fails.
//! - `secrets set` takes one name and no value, and any verb but the four safix
//!   runs fails: nothing here deletes.
//! - An invocation that does not name both `--project backend` and
//!   `--config prd` fails, so a run that left them to the environment does.
//!
//! # Switches
//!
//! - `SAFIX_DOPPLER_STUB_SIGNED_OUT`: no token.
//! - `SAFIX_DOPPLER_STUB_ANSWERS_PROJECT=<project>`: the token belongs to a
//!   config of that project.
//! - `SAFIX_DOPPLER_STUB_MOVES=<name>=<value>`: after the first read of the
//!   name, another writer sets it to that value.
//! - `SAFIX_DOPPLER_STUB_REFUSES_WRITES`: the token may only read.
//! - `SAFIX_DOPPLER_STUB_TRIMS`: the service trims what it stores.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

const SPOOL: &str = "SAFIX_DOPPLER_STUB_SPOOL";

/// The client's scanner refuses a line that fills its buffer.
const BUFFER: usize = 64 * 1024;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Held {
    value: String,
    #[serde(default)]
    restricted: bool,
}

type Config = BTreeMap<String, Held>;

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    refuse_a_value_in_argv_or_environment(&arguments);
    let mut words = Vec::new();
    let mut flags = BTreeMap::new();
    let mut rest = arguments.iter();
    while let Some(word) = rest.next() {
        match word.as_str() {
            "--project" | "--config" => {
                flags.insert(word.as_str(), rest.next().cloned().unwrap_or_default());
            }
            flag if flag.starts_with("--") => {
                flags.insert(flag, String::new());
            }
            word => words.push(word),
        }
    }
    for (flag, declared) in [("--project", "backend"), ("--config", "prd")] {
        if flags.get(flag).map(String::as_str) != Some(declared) {
            fail(&format!(
                "(stub) this invocation names no {flag} {declared}"
            ));
        }
    }
    let json = flags.contains_key("--json");
    if named("SAFIX_DOPPLER_STUB_SIGNED_OUT").is_some() {
        refuse(json, "you must provide a token");
    }
    match words.as_slice() {
        ["configs", "get", "prd"] if json => {
            let project = named("SAFIX_DOPPLER_STUB_ANSWERS_PROJECT")
                .unwrap_or_else(|| String::from("backend"));
            println!(
                "{}",
                serde_json::json!({
                    "name": "prd", "root": true, "locked": false,
                    "environment": "prd", "project": project,
                    "created_at": "", "initial_fetch_at": "", "last_fetch_at": "",
                    "inheritable": false, "inherits": null, "inheritedBy": null,
                })
            );
        }
        ["secrets"] if json && flags.contains_key("--only-names") => {
            let names: BTreeMap<String, BTreeMap<String, String>> = load()
                .into_keys()
                .chain(
                    ["DOPPLER_CONFIG", "DOPPLER_ENVIRONMENT", "DOPPLER_PROJECT"].map(String::from),
                )
                .map(|name| (name, BTreeMap::new()))
                .collect();
            println!("{}", serde_json::json!(names));
        }
        ["secrets", "get", name] if json => get(name, &flags),
        ["secrets", "set", name] if !name.contains('=') => set(name, &flags),
        words => fail(&format!(
            "(stub) safix never runs `doppler {}`",
            words.join(" ")
        )),
    }
    std::process::exit(0);
}

fn get(name: &str, flags: &BTreeMap<&str, String>) {
    let mut config = load();
    let Some(held) = config.get(name).cloned() else {
        moves(name, &mut config);
        if flags.contains_key("--no-exit-on-missing-secret") {
            println!("{{}}");
            return;
        }
        refuse(true, &format!("Could not find requested secret: {name}"));
    };
    // `${NAME}` is replaced by that secret's value in `computed` alone.
    let computed = config
        .iter()
        .fold(held.value.clone(), |text, (other, held)| {
            text.replace(&format!("${{{other}}}"), &held.value)
        });
    let shown = |text: String| (!held.restricted).then_some(text);
    let visibility = if held.restricted {
        "restricted"
    } else {
        "masked"
    };
    let kind = serde_json::json!({ "type": "string" });
    let mut answer = BTreeMap::from([
        ("note", serde_json::json!("")),
        ("computed", serde_json::json!(shown(computed))),
        ("computedVisibility", serde_json::json!(visibility)),
        ("computedValueType", kind.clone()),
    ]);
    if flags.contains_key("--raw") {
        answer.extend([
            ("raw", serde_json::json!(shown(held.value.clone()))),
            ("rawVisibility", serde_json::json!(visibility)),
            ("rawValueType", kind),
        ]);
    }
    println!("{}", serde_json::json!({ name: answer }));
    moves(name, &mut config);
}

/// The other writer, once.
fn moves(name: &str, config: &mut Config) {
    let Some(rule) = named("SAFIX_DOPPLER_STUB_MOVES") else {
        return;
    };
    let done = spool().join("moved");
    if let Some((moved, value)) = rule.split_once('=')
        && moved == name
        && !done.exists()
    {
        let _ = std::fs::write(done, "");
        config.insert(
            name.to_owned(),
            Held {
                value: value.to_owned(),
                restricted: false,
            },
        );
        store(config);
    }
}

fn set(name: &str, flags: &BTreeMap<&str, String>) {
    let mut sent = Vec::new();
    if std::io::stdin().lock().read_to_end(&mut sent).is_err() {
        fail("(stub) standard input could not be read");
    }
    // `bufio.ScanLines`: a line ends at a newline, one carriage return before
    // it dropped, and a last line that is empty is no line.
    let mut lines: Vec<&[u8]> = sent.split(|byte| *byte == b'\n').collect();
    if lines.last().is_some_and(|last| last.is_empty()) {
        lines.pop();
    }
    if lines.iter().any(|line| line.len() >= BUFFER) {
        fail("Unable to read input from stdin\nDoppler Error: bufio.Scanner: token too long");
    }
    let joined = lines
        .iter()
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect::<Vec<_>>()
        .join(&b'\n');
    let mut value = String::from_utf8_lossy(&joined).into_owned();
    if named("SAFIX_DOPPLER_STUB_REFUSES_WRITES").is_some() {
        fail("Unable to set secrets\nDoppler Error: This token does not have write access");
    }
    if named("SAFIX_DOPPLER_STUB_TRIMS").is_some() {
        value = value.trim().to_owned();
    }
    let mut config = load();
    config.insert(
        name.to_owned(),
        Held {
            value: value.clone(),
            restricted: false,
        },
    );
    store(&config);
    record("writes", name);
    if !flags.contains_key("--silent") {
        println!("│ {name} │ {value} │");
    }
}

fn load() -> Config {
    std::fs::read_to_string(spool().join("held.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn store(config: &Config) {
    let _ = std::fs::write(
        spool().join("held.json"),
        serde_json::json!(config).to_string(),
    );
}

fn refuse_a_value_in_argv_or_environment(arguments: &[String]) {
    let mut forbidden: Vec<String> = load().into_values().map(|held| held.value).collect();
    forbidden.push(std::fs::read_to_string(spool().join("forbidden")).unwrap_or_default());
    // The stub's own switches name another writer's value on purpose.
    let environment = std::env::vars()
        .filter(|(name, _)| !name.starts_with("SAFIX_DOPPLER_STUB_"))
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

/// A refusal as the client words it, which under `--json` is one object.
fn refuse(json: bool, message: &str) -> ! {
    if json {
        fail(&serde_json::json!({ "error": message }).to_string());
    }
    fail(&format!("Doppler Error: {message}"));
}

fn fail(message: &str) -> ! {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{message}\n").as_bytes());
    std::process::exit(1);
}
