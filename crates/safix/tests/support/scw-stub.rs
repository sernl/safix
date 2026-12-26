//! A Scaleway CLI for Secret Manager whose behaviour is asserted rather than
//! assumed.
//!
//! # Where its fidelity comes from
//!
//! The source of scaleway-cli 2.62.0, the version nixpkgs packages at this
//! flake's pin, read on 2026-12-25 at the tag `v2.62.0`, with the
//! `scaleway-sdk-go` revision it names, `a9e3a58d2c5a`:
//!
//! - `internal/namespaces/secret/v1beta1/secret_cli.go`: the commands, their
//!   `key=value` arguments and the positional secret id.
//! - `custom_secret_version.go` and `core/arg_file_content.go`: `data=@<path>`
//!   reads the file's bytes.
//! - `api/secret/v1beta1/secret_sdk.go`: the members of a secret, a version and
//!   an access, whose `data` Go encodes as standard base64.
//! - `core/printer.go` and `core/error.go`: with `--output=json` a refusal is a
//!   JSON document on standard error, with exit status 1.
//! - `internal/platform/terminal/terminal_client.go`: `no credentials
//!   provided`, and a malformed secret key quoted in the refusal.
//!
//! The service itself is not observed.
//!
//! # What it enforces, beyond `cloud_stub`'s
//!
//! - Any operation but the six below fails, and so does one that names no region
//!   or does not ask for JSON.
//! - A value is accepted only as `data=@/dev/stdin`.
//! - `SCW_DEBUG` has to be off, because it prints request bodies.
//!
//! # Its own switches
//!
//! - `SAFIX_SCW_STUB_BAD_KEY=<key>`: the CLI is configured with a malformed
//!   secret key.
//! - `SAFIX_SCW_STUB_TWICE=<address>`: two secrets hold that path and name, from
//!   the moment one does.
//! - `SAFIX_SCW_STUB_STATUS=<status>`: the latest version's status.
//! - `SAFIX_SCW_STUB_SPENT=secret|version`: the secret's policy, or the version's
//!   own, expires a version once it is accessed.

mod cloud_stub;

use cloud_stub::{Held, Stub, answer, fail};
use serde_json::json;

const STUB: Stub = Stub("SCW");

fn main() -> ! {
    let arguments = STUB.begin();
    if std::env::var("SCW_DEBUG").as_deref() != Ok("false") {
        fail(2, "(stub) scw runs with SCW_DEBUG=false");
    }
    if !arguments.iter().any(|word| word == "--output=json") {
        fail(2, "(stub) every invocation asks for JSON");
    }
    if STUB.switch("SIGNED_OUT").is_some() {
        refused(&json!({
            "message": "no credentials provided",
            "error": {},
            "details": "You can create a new API keypair using the command \"scw login\".",
            "hint": "You can check your credentials here: https://console.scaleway.com/iam/api-keys",
        }));
    }
    if let Some(key) = STUB.switch("BAD_KEY") {
        refused(&json!({
            "message": format!("invalid secret key format '{key}', expected a UUID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"),
            "error": {},
        }));
    }
    let named = |name: &str| {
        arguments
            .iter()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
    };
    if named("region").is_none() {
        fail(2, "(stub) safix names the region in every invocation");
    }
    let words: Vec<&str> = arguments
        .iter()
        .map(String::as_str)
        .filter(|word| !word.contains('='))
        .collect();
    match (words.as_slice(), named("project-id")) {
        (["secret", "secret", "list"], Some(project)) => {
            list(project, named("name"), named("path"));
        }
        (["secret", "secret", "create"], Some(project)) => {
            create(project, named("name"), named("path"));
        }
        (["secret", "version", "get", id], None) if named("revision") == Some("latest") => get(id),
        (["secret", "version", "access", id], None) => access(id, named("revision")),
        (["secret", "version", "create", id], None) if named("data") == Some("@/dev/stdin") => {
            create_version(id);
        }
        _ => fail(
            2,
            &format!("(stub) safix never runs `scw {}`", arguments.join(" ")),
        ),
    }
}

fn refused(document: &serde_json::Value) -> ! {
    fail(1, &document.to_string())
}

fn absent(resource: &str, id: &str) -> ! {
    refused(&json!({
        "error": format!("scaleway-sdk-go: resource {resource} with ID {id} is not found"),
    }))
}

/// A stable id for one address, in a UUID's shape.
fn id_of(address: &str) -> String {
    let hash = address
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!(
        "{:08x}-0000-4000-8000-{:012x}",
        hash >> 32,
        hash & 0xffff_ffff
    )
}

fn address(path: Option<&str>, name: Option<&str>) -> String {
    let (Some(path), Some(name)) = (path, name) else {
        fail(2, "(stub) safix names the path and the name together");
    };
    format!("{}/{name}", path.trim_end_matches('/'))
}

fn found(id: &str) -> Held {
    STUB.names()
        .into_iter()
        .find(|address| id_of(address) == id)
        .and_then(|address| STUB.load(&address))
        .unwrap_or_else(|| absent("secret", id))
}

fn expiring(on: &str) -> serde_json::Value {
    if STUB.switch("SPENT").as_deref() == Some(on) {
        json!({ "expires_once_accessed": true, "action": "delete" })
    } else {
        serde_json::Value::Null
    }
}

fn described(project: &str, held: &Held, id: &str) -> serde_json::Value {
    let (path, name) = held.name.rsplit_once('/').unwrap_or(("", &held.name));
    json!({
        "id": id,
        "project_id": project,
        "name": name,
        "path": if path.is_empty() { "/" } else { path },
        "status": "ready",
        "type": "opaque",
        "version_count": held.versions.len(),
        "ephemeral_policy": expiring("secret"),
    })
}

fn list(project: &str, name: Option<&str>, path: Option<&str>) -> ! {
    let mut secrets = Vec::new();
    for listed in STUB.names() {
        let Some(held) = STUB.load(&listed) else {
            continue;
        };
        let secret = described(project, &held, &id_of(&listed));
        let selected = |member: &str, wanted: Option<&str>| {
            wanted.is_none_or(|wanted| {
                secret.get(member).and_then(|held| held.as_str()) == Some(wanted)
            })
        };
        if !selected("name", name) || !selected("path", path) {
            continue;
        }
        if STUB.switch("TWICE").as_deref() == Some(listed.as_str()) {
            secrets.push(described(
                project,
                &held,
                "ffffffff-0000-4000-8000-000000000000",
            ));
        }
        secrets.push(secret);
    }
    if secrets.is_empty() && path.is_some() {
        STUB.appears(&address(path, name));
    }
    answer(&json!(secrets))
}

fn create(project: &str, name: Option<&str>, path: Option<&str>) -> ! {
    let held = Held {
        name: address(path, name),
        versions: Vec::new(),
    };
    STUB.store(&held);
    answer(&described(project, &held, &id_of(&held.name)))
}

fn version(id: &str, revision: usize) -> serde_json::Value {
    json!({
        "revision": revision,
        "secret_id": id,
        "status": STUB.switch("STATUS").unwrap_or_else(|| String::from("enabled")),
        "latest": true,
        "ephemeral_properties": expiring("version"),
    })
}

fn get(id: &str) -> ! {
    match found(id).versions.len() {
        0 => absent("secret_version", id),
        latest => answer(&version(id, latest)),
    }
}

fn access(id: &str, revision: Option<&str>) -> ! {
    let held = found(id);
    let revision: usize = revision
        .and_then(|revision| revision.parse().ok())
        .unwrap_or_else(|| fail(2, "(stub) safix accesses a numbered revision"));
    let Some(value) = revision.checked_sub(1).and_then(|at| held.versions.get(at)) else {
        absent("secret_version", id);
    };
    if revision == held.versions.len() {
        STUB.moves(&held.name);
    }
    let answered = id_of(&STUB.answered(&held.name));
    answer(&json!({
        "secret_id": answered,
        "revision": revision,
        "data": cloud_stub::base64(value),
        "data_crc32": null,
        "type": "opaque",
    }))
}

fn create_version(id: &str) -> ! {
    let value = STUB.body();
    let held = found(id);
    let revision = STUB.add(&held.name, value);
    answer(&version(id, revision))
}
