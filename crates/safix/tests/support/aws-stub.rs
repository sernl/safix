//! An AWS CLI for Secrets Manager and Parameter Store whose behaviour is
//! asserted rather than assumed.
//!
//! # Where its fidelity comes from
//!
//! The operations, their members and the error codes are those of the AWS API
//! references for Secrets Manager (`GetSecretValue`, `DescribeSecret`,
//! `CreateSecret`, `PutSecretValue`, `ListSecrets`) and Systems Manager
//! (`GetParameter`, `PutParameter`, `DescribeParameters`), read on 2026-12-24.
//! The way `aws` prints them, an error as `An error occurred (<code>) when
//! calling the <Operation> operation: <message>` on standard error with exit
//! status 254 and missing credentials as `Unable to locate credentials` with
//! exit status 253, is awscli2 2.36.31's, which `checks.safix-aws-cli` drives
//! against moto 5.2.3 with the same vectors this stub answers. A `file://`
//! parameter is read the way `awscli/paramfile.py` reads it at that version: in
//! text mode, so a carriage return, alone or before a newline, arrives as a
//! newline. The services themselves are not observed by any check.
//!
//! # What it enforces rather than records
//!
//! - An invocation whose argument vector or environment carries a value it
//!   holds, or a line of the spool's `forbidden` file, fails.
//! - Any operation but the eight above fails: safix never deletes, restores or
//!   rotates.
//! - A value is accepted only as `file:///dev/stdin`, read from standard input.
//! - An invocation without `--output json` fails, because the runtime parses
//!   JSON and a profile may default to text.
//! - The environment has to pin UTF-8, for a Python that reads `PYTHONUTF8` and
//!   for one started with `-I`, which reads the locale instead.
//! - `put-parameter` fails unless `AWS_MAX_ATTEMPTS` is 1: the operation has no
//!   idempotency token, so a repeat of one that landed is a second write.
//!
//! # Switches
//!
//! - `SAFIX_AWS_STUB_SIGNED_OUT`: every invocation answers as a CLI with no
//!   credentials does.
//! - `SAFIX_AWS_STUB_MOVES=<name>`: after answering a read of that name with
//!   decryption, the name gains a version holding the same value, as if
//!   another writer had written it.
//! - `SAFIX_AWS_STUB_APPEARS=<name>=<value>`: after answering that the name is
//!   absent, another writer creates it with that value.
//! - `SAFIX_AWS_STUB_ANSWERS_AS=<name>=<other>`: `--secret-id <name>` answers
//!   with the secret named `<other>`, the way a partial ARN resolves.
//! - `SAFIX_AWS_STUB_GARBLES`: a write is answered as done and keeps the value
//!   sent with a `!` after it.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

/// Where the stub's secrets, parameters and records live.
const SPOOL: &str = "SAFIX_AWS_STUB_SPOOL";

const ACCOUNT_ARN: &str = "arn:aws:secretsmanager:us-east-1:123456789012:secret";

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    refuse_a_value_in_argv_or_environment(&arguments);
    if named("SAFIX_AWS_STUB_SIGNED_OUT").is_some() {
        let _ = std::io::stderr().lock().write_all(
            b"\nUnable to locate credentials. You can configure credentials by running \"aws login\".\n",
        );
        std::process::exit(253);
    }
    for (variable, wanted) in [("PYTHONUTF8", "1"), ("LC_ALL", "C.UTF-8")] {
        if std::env::var(variable).as_deref() != Ok(wanted) {
            fail(2, &format!("(stub) aws runs with {variable}={wanted}"));
        }
    }
    let (Some(service), Some(operation)) = (arguments.first(), arguments.get(1)) else {
        usage("too few arguments");
    };
    let flags = Flags::parse(arguments.get(2..).unwrap_or_default());
    if flags.value("--output") != Some("json") {
        usage("(stub) every invocation from safix names --output json");
    }
    match (service.as_str(), operation.as_str()) {
        ("sts", "get-caller-identity") => {
            println!(
                r#"{{"UserId":"AIDASTUB","Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/stub"}}"#
            );
            std::process::exit(0);
        }
        ("secretsmanager", "get-secret-value") => get_secret_value(&flags),
        ("secretsmanager", "describe-secret") => describe_secret(&flags),
        ("secretsmanager", "create-secret") => create_secret(&flags),
        ("secretsmanager", "put-secret-value") => put_secret_value(&flags),
        ("secretsmanager", "list-secrets") => list_secrets(),
        ("ssm", "get-parameter") => get_parameter(&flags),
        ("ssm", "put-parameter") => put_parameter(&flags),
        ("ssm", "describe-parameters") => describe_parameters(),
        (service, operation) => usage(&format!(
            "(stub) safix never runs `aws {service} {operation}`: no mode deletes, restores or rotates"
        )),
    }
}

struct Flags(BTreeMap<String, Option<String>>);

impl Flags {
    fn parse(words: &[String]) -> Self {
        let mut flags = BTreeMap::new();
        let mut words = words.iter().peekable();
        while let Some(word) = words.next() {
            if !word.starts_with("--") {
                usage(&format!("(stub) unexpected argument {word}"));
            }
            let value = match words.peek() {
                Some(next) if !next.starts_with("--") => words.next().cloned(),
                _ => None,
            };
            flags.insert(word.clone(), value);
        }
        Self(flags)
    }

    fn value(&self, flag: &str) -> Option<&str> {
        self.0.get(flag).and_then(|value| value.as_deref())
    }

    fn has(&self, flag: &str) -> bool {
        self.0.contains_key(flag)
    }

    fn required(&self, flag: &str) -> String {
        self.value(flag).map_or_else(
            || usage(&format!("the following arguments are required: {flag}")),
            str::to_owned,
        )
    }

    /// The value a `file://` parameter names, read as the CLI reads it.
    fn body(&self, flag: &str) -> String {
        if self.value(flag) != Some("file:///dev/stdin") {
            usage(&format!(
                "(stub) safix passes {flag} only as file:///dev/stdin, never the value itself"
            ));
        }
        let mut bytes = Vec::new();
        if std::io::stdin().lock().read_to_end(&mut bytes).is_err() {
            usage("(stub) standard input could not be read");
        }
        let Ok(text) = String::from_utf8(bytes) else {
            fail(
                255,
                "\nError parsing parameter: Unable to load paramfile (/dev/stdin), text contents could not be decoded.",
            );
        };
        text.replace("\r\n", "\n").replace('\r', "\n")
    }
}

/// One secret: its versions, oldest first, the last being `AWSCURRENT`.
#[derive(serde::Serialize, serde::Deserialize)]
struct SecretRecord {
    versions: Vec<(String, String)>,
}

/// One parameter: its type and every version's value, oldest first.
#[derive(serde::Serialize, serde::Deserialize)]
struct Parameter {
    kind: String,
    history: Vec<String>,
}

fn secret_id(flags: &Flags) -> String {
    let asked = flags.required("--secret-id");
    if let Some(rule) = named("SAFIX_AWS_STUB_ANSWERS_AS")
        && let Some((name, other)) = rule.split_once('=')
        && name == asked
    {
        return other.to_owned();
    }
    asked
}

fn get_secret_value(flags: &Flags) -> ! {
    let name = secret_id(flags);
    let Some(secret) = load::<SecretRecord>("sm", &name) else {
        absent_secret(&name, "GetSecretValue");
    };
    let asked = flags.value("--version-id");
    // The service's words for a secret with no version under a stage:
    // <https://github.com/boto/boto3/issues/2794>.
    if asked.is_none() && secret.versions.is_empty() {
        fail(
            254,
            "\nAn error occurred (ResourceNotFoundException) when calling the GetSecretValue operation: Secrets Manager can't find the specified secret value for staging label: AWSCURRENT",
        );
    }
    let Some((version, value)) = secret
        .versions
        .iter()
        .rev()
        .find(|(version, _)| asked.is_none_or(|asked| asked == version))
    else {
        absent_secret(&name, "GetSecretValue");
    };
    println!(
        "{}",
        serde_json::json!({
            "ARN": format!("{ACCOUNT_ARN}:{name}-AbCdEf"),
            "Name": name,
            "VersionId": version,
            "SecretString": value,
            "VersionStages": ["AWSCURRENT"],
            "CreatedDate": "2026-12-24T09:00:00+13:00",
        })
    );
    if asked.is_none() && named("SAFIX_AWS_STUB_MOVES").as_deref() == Some(name.as_str()) {
        let mut moved = secret;
        let value = moved
            .versions
            .last()
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        moved
            .versions
            .push((version_id(moved.versions.len()), value));
        store("sm", &name, &moved);
    }
    std::process::exit(0);
}

fn describe_secret(flags: &Flags) -> ! {
    let name = secret_id(flags);
    let Some(secret) = load::<SecretRecord>("sm", &name) else {
        absent_secret(&name, "DescribeSecret");
    };
    let count = secret.versions.len();
    let stages: serde_json::Map<String, serde_json::Value> = secret
        .versions
        .iter()
        .enumerate()
        .filter_map(|(index, (version, _))| {
            let label = match count.checked_sub(index)? {
                1 => "AWSCURRENT",
                2 => "AWSPREVIOUS",
                _ => return None,
            };
            Some((version.clone(), serde_json::json!([label])))
        })
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "ARN": format!("{ACCOUNT_ARN}:{name}-AbCdEf"),
            "Name": name,
            "VersionIdsToStages": stages,
        })
    );
    std::process::exit(0);
}

fn create_secret(flags: &Flags) -> ! {
    let name = flags.required("--name");
    let value = garbled(flags.body("--secret-string"));
    if load::<SecretRecord>("sm", &name).is_some() {
        fail(
            254,
            &format!(
                "\nAn error occurred (ResourceExistsException) when calling the CreateSecret operation: The operation failed because the secret {name} already exists."
            ),
        );
    }
    let version = version_id(0);
    store(
        "sm",
        &name,
        &SecretRecord {
            versions: vec![(version.clone(), value)],
        },
    );
    record("writes", &format!("create-secret {name}"));
    println!(
        "{}",
        serde_json::json!({
            "ARN": format!("{ACCOUNT_ARN}:{name}-AbCdEf"),
            "Name": name,
            "VersionId": version,
        })
    );
    std::process::exit(0);
}

fn put_secret_value(flags: &Flags) -> ! {
    let name = secret_id(flags);
    let value = garbled(flags.body("--secret-string"));
    let Some(mut secret) = load::<SecretRecord>("sm", &name) else {
        absent_secret(&name, "PutSecretValue");
    };
    let version = version_id(secret.versions.len());
    secret.versions.push((version.clone(), value));
    store("sm", &name, &secret);
    record("writes", &format!("put-secret-value {name}"));
    println!(
        "{}",
        serde_json::json!({
            "ARN": format!("{ACCOUNT_ARN}:{name}-AbCdEf"),
            "Name": name,
            "VersionId": version,
            "VersionStages": ["AWSCURRENT"],
        })
    );
    std::process::exit(0);
}

fn list_secrets() -> ! {
    let list: Vec<serde_json::Value> = names("sm")
        .into_iter()
        .map(|name| serde_json::json!({ "ARN": format!("{ACCOUNT_ARN}:{name}-AbCdEf"), "Name": name }))
        .collect();
    println!("{}", serde_json::json!({ "SecretList": list }));
    std::process::exit(0);
}

fn get_parameter(flags: &Flags) -> ! {
    let asked = flags.required("--name");
    let (name, selected) = match asked.split_once(':') {
        Some((name, version)) => (name.to_owned(), version.parse::<usize>().ok()),
        None => (asked, None),
    };
    let Some(parameter) = load::<Parameter>("ssm", &name) else {
        if let Some(rule) = named("SAFIX_AWS_STUB_APPEARS")
            && let Some((appearing, value)) = rule.split_once('=')
            && appearing == name
        {
            store(
                "ssm",
                &name,
                &Parameter {
                    kind: String::from("SecureString"),
                    history: vec![value.to_owned()],
                },
            );
        }
        fail(
            254,
            "\nAn error occurred (ParameterNotFound) when calling the GetParameter operation: ",
        );
    };
    let version = selected.unwrap_or(parameter.history.len());
    let Some(stored) = version
        .checked_sub(1)
        .and_then(|index| parameter.history.get(index))
    else {
        fail(
            254,
            "\nAn error occurred (ParameterVersionNotFound) when calling the GetParameter operation: ",
        );
    };
    let decrypted = flags.has("--with-decryption") || parameter.kind != "SecureString";
    let value = if decrypted {
        stored.clone()
    } else {
        String::from("AQICAHstubciphertext")
    };
    println!(
        "{}",
        serde_json::json!({
            "Parameter": {
                "Name": name,
                "Type": parameter.kind,
                "Value": value,
                "Version": version,
                "LastModifiedDate": "2026-12-24T09:00:00+13:00",
                "ARN": format!("arn:aws:ssm:us-east-1:123456789012:parameter{name}"),
                "DataType": "text",
            }
        })
    );
    if decrypted
        && selected.is_none()
        && named("SAFIX_AWS_STUB_MOVES").as_deref() == Some(name.as_str())
    {
        let mut moved = parameter;
        let value = moved.history.last().cloned().unwrap_or_default();
        moved.history.push(value);
        store("ssm", &name, &moved);
    }
    std::process::exit(0);
}

fn put_parameter(flags: &Flags) -> ! {
    let name = flags.required("--name");
    let value = garbled(flags.body("--value"));
    if std::env::var("AWS_MAX_ATTEMPTS").as_deref() != Ok("1") {
        fail(
            2,
            "(stub) a repeated put-parameter is a second write, so safix runs it with AWS_MAX_ATTEMPTS=1",
        );
    }
    let existing = load::<Parameter>("ssm", &name);
    let parameter = match existing {
        Some(_) if !flags.has("--overwrite") => fail(
            254,
            "\nAn error occurred (ParameterAlreadyExists) when calling the PutParameter operation: The parameter already exists. To overwrite this request value, set the overwrite option in the request to true.",
        ),
        Some(mut parameter) => {
            parameter.history.push(value);
            parameter
        }
        None => {
            let Some(kind) = flags.value("--type") else {
                fail(
                    254,
                    "\nAn error occurred (ValidationException) when calling the PutParameter operation: A parameter type is required when you create a parameter.",
                );
            };
            Parameter {
                kind: kind.to_owned(),
                history: vec![value],
            }
        }
    };
    store("ssm", &name, &parameter);
    record("writes", &format!("put-parameter {name}"));
    println!(
        "{}",
        serde_json::json!({ "Version": parameter.history.len(), "Tier": "Standard" })
    );
    std::process::exit(0);
}

fn describe_parameters() -> ! {
    let list: Vec<serde_json::Value> = names("ssm")
        .into_iter()
        .map(|name| serde_json::json!({ "Name": name, "Type": "SecureString" }))
        .collect();
    println!("{}", serde_json::json!({ "Parameters": list }));
    std::process::exit(0);
}

/// The value a write keeps: what was sent, or with the switch something else.
fn garbled(value: String) -> String {
    if named("SAFIX_AWS_STUB_GARBLES").is_some() {
        format!("{value}!")
    } else {
        value
    }
}

fn absent_secret(name: &str, operation: &str) -> ! {
    if operation == "GetSecretValue"
        && let Some(rule) = named("SAFIX_AWS_STUB_APPEARS")
        && let Some((appearing, value)) = rule.split_once('=')
        && appearing == name
    {
        store(
            "sm",
            name,
            &SecretRecord {
                versions: vec![(version_id(0), value.to_owned())],
            },
        );
    }
    fail(
        254,
        &format!(
            "\nAn error occurred (ResourceNotFoundException) when calling the {operation} operation: Secrets Manager can't find the specified secret."
        ),
    );
}

fn version_id(index: usize) -> String {
    format!("00000000-0000-4000-8000-{index:012}")
}

fn file_of(kind: &str, name: &str) -> PathBuf {
    spool().join(kind).join(name.replace('/', "%"))
}

fn load<T: serde::de::DeserializeOwned>(kind: &str, name: &str) -> Option<T> {
    serde_json::from_str(&std::fs::read_to_string(file_of(kind, name)).ok()?).ok()
}

fn store<T: serde::Serialize>(kind: &str, name: &str, item: &T) {
    let file = file_of(kind, name);
    if let Some(parent) = file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(file, serde_json::to_string(item).unwrap_or_default());
}

fn names(kind: &str) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(spool().join(kind))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| name.replace('%', "/"))
        .collect();
    found.sort();
    found
}

/// Every value the stub holds, and every line of the spool's `forbidden` file.
fn values() -> Vec<String> {
    let mut held: Vec<String> = names("sm")
        .iter()
        .filter_map(|name| load::<SecretRecord>("sm", name))
        .flat_map(|secret| secret.versions.into_iter().map(|(_, value)| value))
        .collect();
    held.extend(
        names("ssm")
            .iter()
            .filter_map(|name| load::<Parameter>("ssm", name))
            .flat_map(|parameter| parameter.history),
    );
    held.extend(
        std::fs::read_to_string(spool().join("forbidden"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned),
    );
    held.retain(|value| value.trim().len() >= 4);
    held
}

fn refuse_a_value_in_argv_or_environment(arguments: &[String]) {
    let held = values();
    // The stub's own switches name another writer's value on purpose.
    let environment: Vec<String> = std::env::vars()
        .filter(|(key, _)| !key.starts_with("SAFIX_AWS_STUB_"))
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    for word in arguments.iter().chain(environment.iter()) {
        for value in &held {
            for line in value.lines().filter(|line| line.len() >= 4) {
                if word.contains(line) {
                    fail(
                        255,
                        &format!(
                            "(stub) an argument or environment variable carries a value: {word}"
                        ),
                    );
                }
            }
        }
    }
}

fn spool() -> PathBuf {
    PathBuf::from(named(SPOOL).unwrap_or_else(|| fail(255, &format!("{SPOOL} names no directory"))))
}

fn named(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .filter(|value| !value.is_empty())
}

fn record(name: &str, line: &str) {
    let spool = spool();
    let _ = std::fs::create_dir_all(&spool);
    let path = spool.join(name);
    let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
    existing.push_str(line);
    existing.push('\n');
    let _ = std::fs::write(path, existing);
}

fn usage(message: &str) -> ! {
    fail(
        252,
        &format!("usage: aws [options] <command> <subcommand> [parameters]\naws: error: {message}"),
    )
}

fn fail(code: i32, message: &str) -> ! {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{message}\n").as_bytes());
    std::process::exit(code);
}
