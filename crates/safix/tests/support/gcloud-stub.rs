//! A Google Cloud CLI for Secret Manager whose behaviour is asserted rather
//! than assumed.
//!
//! # Where its fidelity comes from
//!
//! The source of google-cloud-sdk 591.0.0, the version nixpkgs packages at this
//! flake's pin, read on 2026-12-25 from the published archive:
//!
//! - `surface/secrets/create.py`: `create --data-file` creates the secret, adds
//!   a version only where there is data, and answers with the secret.
//! - `surface/secrets/versions/{access,add,describe}.py`: `latest` or a number,
//!   and an answer that names the version.
//! - `command_lib/secrets/util.py`: `-` reads standard input as bytes, at most
//!   65536 of them.
//! - `surface/auth/list.py`: an empty list and exit status 0 when no account is
//!   credentialed, with the login named on standard error.
//! - `api_lib/util/exceptions.py`: a service error as `<STATUS>: <message>`,
//!   which `gcloud` prints after `ERROR: (gcloud.<command>)` with exit status 1.
//! - `apitools`' `encoding_helper.py`: bytes in JSON as URL-safe base64.
//!
//! The wording of the service's messages is written from its documentation and
//! is not observed; the runtime reads only their status word.
//!
//! # What it enforces, beyond `cloud_stub`'s
//!
//! - Any operation but the eight below fails.
//! - A format without `private` fails, because the CLI would copy the payload
//!   into its log file.
//! - A value is accepted only through `--data-file=-`.
//!
//! `SAFIX_GCLOUD_STUB_DISABLED=1` answers an access as the service does when the
//! latest version is disabled.

mod cloud_stub;

use cloud_stub::{Held, Stub, answer, fail};
use serde_json::json;

const STUB: Stub = Stub("GCLOUD");

fn main() -> ! {
    let arguments = STUB.begin();
    let words: Vec<&str> = arguments
        .iter()
        .map(String::as_str)
        .filter(|word| !word.starts_with("--"))
        .collect();
    let flag = |name: &str| {
        arguments
            .iter()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
    };
    if flag("--format") != Some("json[private]") {
        fail(
            2,
            "(stub) an answer not marked private is copied into gcloud's log file",
        );
    }
    if words == ["auth", "list"] {
        accounts();
    }
    if STUB.switch("SIGNED_OUT").is_some() {
        fail(
            1,
            "ERROR: (gcloud.secrets) You do not currently have an active account selected.\nPlease run:\n\n  $ gcloud auth login\n\nto obtain new credentials.",
        );
    }
    let Some(project) = flag("--project") else {
        fail(2, "(stub) safix names the project in every invocation");
    };
    let from_stdin = flag("--data-file") == Some("-");
    match (words.as_slice(), flag("--secret")) {
        (["secrets", "versions", "access", version], Some(name)) => access(project, name, version),
        (["secrets", "versions", "describe", "latest"], Some(name)) => describe(project, name),
        (["secrets", "describe", name], None) => secret(project, name),
        (["secrets", "create", name], None) if from_stdin => create(project, name),
        (["secrets", "versions", "add", name], None) if from_stdin => add(project, name),
        (["secrets", "list"], None) => list(project),
        _ => fail(
            2,
            &format!("(stub) safix never runs `gcloud {}`", arguments.join(" ")),
        ),
    }
}

fn accounts() -> ! {
    if STUB.switch("SIGNED_OUT").is_some() {
        eprintln!(
            "\nNo credentialed accounts.\n\nTo login, run:\n  $ gcloud auth login `ACCOUNT`\n"
        );
        answer(&json!([]));
    }
    answer(&json!([
        { "account": "idle@example.com", "status": "" },
        { "account": "deploy@example.com", "status": "ACTIVE" },
    ]))
}

fn refused(command: &str, status: &str, message: &str) -> ! {
    fail(
        1,
        &format!("ERROR: (gcloud.secrets.{command}) {status}: {message}"),
    )
}

/// The name of a version as the service spells it.
fn resource(project: &str, name: &str, version: usize) -> String {
    format!("projects/{project}/secrets/{name}/versions/{version}")
}

fn access(project: &str, asked: &str, version: &str) -> ! {
    let name = STUB.answered(asked);
    let versions = STUB
        .load(&name)
        .map(|held| held.versions)
        .unwrap_or_default();
    let number = match version {
        "latest" => versions.len(),
        number => number.parse().unwrap_or(0),
    };
    let Some(value) = number.checked_sub(1).and_then(|at| versions.get(at)) else {
        refused(
            "versions.access",
            "NOT_FOUND",
            &format!("Secret [projects/{project}/secrets/{name}] not found or has no versions."),
        );
    };
    if STUB.switch("DISABLED").is_some() {
        refused(
            "versions.access",
            "FAILED_PRECONDITION",
            &format!(
                "Secret Version [{}] is in DISABLED state.",
                resource(project, &name, number)
            ),
        );
    }
    if version == "latest" {
        STUB.moves(&name);
    }
    answer(&json!({
        "name": resource(project, &name, number),
        "payload": { "data": base64_url(value), "dataCrc32c": "0" },
    }))
}

fn describe(project: &str, name: &str) -> ! {
    match STUB.load(name).map(|held| held.versions.len()) {
        Some(number) if number > 0 => answer(&json!({
            "name": resource(project, name, number),
            "state": "ENABLED",
            "createTime": "2026-12-25T00:00:00Z",
        })),
        _ => refused(
            "versions.describe",
            "NOT_FOUND",
            &format!("Secret [projects/{project}/secrets/{name}] not found or has no versions."),
        ),
    }
}

fn secret(project: &str, name: &str) -> ! {
    if STUB.load(name).is_some() {
        answer(&json!({ "name": format!("projects/{project}/secrets/{name}") }));
    }
    STUB.appears(name);
    refused(
        "describe",
        "NOT_FOUND",
        &format!("Secret [projects/{project}/secrets/{name}] not found."),
    )
}

fn payload() -> Vec<u8> {
    let bytes = STUB.body();
    if bytes.len() > 65_536 {
        fail(
            1,
            "ERROR: (gcloud.secrets) The file [-] is larger than the maximum size of 65536 bytes.",
        );
    }
    bytes
}

fn create(project: &str, name: &str) -> ! {
    let value = payload();
    if STUB.load(name).is_some() {
        refused(
            "create",
            "ALREADY_EXISTS",
            &format!("Secret [projects/{project}/secrets/{name}] already exists."),
        );
    }
    if value.is_empty() {
        STUB.store(&Held {
            name: name.to_owned(),
            versions: Vec::new(),
        });
    } else {
        STUB.add(name, value);
        eprintln!("Created version [1] of the secret [{name}].");
    }
    answer(&json!({
        "name": format!("projects/{project}/secrets/{name}"),
        "replication": { "automatic": {} },
    }))
}

fn add(project: &str, name: &str) -> ! {
    let value = payload();
    if STUB.load(name).is_none() {
        refused(
            "versions.add",
            "NOT_FOUND",
            &format!("Secret [projects/{project}/secrets/{name}] not found."),
        );
    }
    let number = STUB.add(name, value);
    eprintln!("Created version [{number}] of the secret [{name}].");
    answer(&json!({
        "name": resource(project, name, number),
        "clientSpecifiedPayloadChecksum": true,
        "state": "ENABLED",
    }))
}

fn list(project: &str) -> ! {
    let secrets: Vec<serde_json::Value> = STUB
        .names()
        .iter()
        .map(|name| json!({ "name": format!("projects/{project}/secrets/{name}") }))
        .collect();
    answer(&json!(secrets))
}

fn base64_url(bytes: &[u8]) -> String {
    cloud_stub::base64(bytes)
        .replace('+', "-")
        .replace('/', "_")
}
