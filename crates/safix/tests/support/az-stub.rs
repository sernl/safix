//! An Azure CLI for Key Vault secrets whose behaviour is asserted rather than
//! assumed.
//!
//! # Where its fidelity comes from
//!
//! The source of azure-cli 2.91.0, the version nixpkgs packages at this flake's
//! pin, read on 2026-12-25 at the tag `azure-cli-2.91.0`:
//!
//! - `keyvault/_params.py` and `_validators.py`'s
//!   `process_secret_set_namespace`: `--file` with `--encoding utf-8` is read in
//!   text mode, so a carriage return, alone or before a newline, arrives as a
//!   newline, and the new version is tagged `file-encoding`.
//! - `keyvault/_transformers.py`'s `transform_secret_set` and
//!   `transform_secret_list`: the members of an answer.
//! - `core/util.py` and `core/_profile.py`: a refusal as `ERROR: <message>` on
//!   standard error, exit status 3 for a secret that is not found and 1 when
//!   signed out, with `Please run 'az login' to setup account.`
//! - `core/sdk/policies.py`: with a log file enabled the CLI writes request and
//!   response bodies to it.
//!
//! The service's own messages are written from its documentation and are not
//! observed; the runtime reads only the code `SecretNotFound`.
//!
//! # What it enforces, beyond `cloud_stub`'s
//!
//! - Any operation but the four below fails, and so does one without `--output
//!   json` and `--only-show-errors`.
//! - A value is accepted only as `--file /dev/stdin --encoding utf-8`.
//! - The environment has to pin UTF-8 for a Python that reads `PYTHONUTF8` and
//!   for one that ignores it, and to turn the log file off.
//!
//! `SAFIX_AZ_STUB_DELETED=1` answers a set as a vault does while the name is
//! held by a deleted secret that can be recovered.

mod cloud_stub;

use cloud_stub::{Held, Stub, answer, fail};
use serde_json::json;

const STUB: Stub = Stub("AZ");

fn main() -> ! {
    let arguments = STUB.begin();
    for (variable, wanted) in [
        ("PYTHONUTF8", "1"),
        ("LC_ALL", "C.UTF-8"),
        ("AZURE_LOGGING_ENABLE_LOG_FILE", "false"),
    ] {
        if std::env::var(variable).as_deref() != Ok(wanted) {
            fail(2, &format!("(stub) az runs with {variable}={wanted}"));
        }
    }
    let flag = |name: &str| {
        arguments
            .iter()
            .position(|word| word == name)
            .and_then(|at| arguments.get(at.saturating_add(1)))
            .map(String::as_str)
    };
    if flag("--output") != Some("json")
        || !arguments.iter().any(|word| word == "--only-show-errors")
    {
        fail(2, "(stub) every invocation asks for JSON and errors alone");
    }
    if STUB.switch("SIGNED_OUT").is_some() {
        fail(1, "ERROR: Please run 'az login' to setup account.");
    }
    let words: Vec<&str> = arguments
        .iter()
        .map(String::as_str)
        .take_while(|word| !word.starts_with("--"))
        .collect();
    if words == ["account", "show"] {
        answer(&json!({ "id": "00000000-0000-0000-0000-000000000000", "state": "Enabled" }));
    }
    let Some(vault) = flag("--vault-name") else {
        fail(2, "(stub) safix names the vault in every invocation");
    };
    match (words.as_slice(), flag("--name")) {
        (["keyvault", "secret", "show"], Some(name)) => show(vault, name, flag("--version")),
        (["keyvault", "secret", "set"], Some(name))
            if flag("--file") == Some("/dev/stdin") && flag("--encoding") == Some("utf-8") =>
        {
            set(vault, name)
        }
        (["keyvault", "secret", "list"], None) => list(vault),
        _ => fail(
            2,
            &format!("(stub) safix never runs `az {}`", arguments.join(" ")),
        ),
    }
}

fn version_id(number: usize) -> String {
    format!("{number:032x}")
}

fn bundle(vault: &str, held: &Held, number: usize) -> serde_json::Value {
    let value = number
        .checked_sub(1)
        .and_then(|at| held.versions.get(at))
        .map(|value| String::from_utf8_lossy(value));
    json!({
        "attributes": { "enabled": true },
        "contentType": null,
        "id": format!("https://{vault}.vault.azure.net/secrets/{}/{}", held.name, version_id(number)),
        "kid": null,
        "managed": null,
        "name": held.name,
        "tags": { "file-encoding": "utf-8" },
        "value": value,
    })
}

fn show(vault: &str, asked: &str, version: Option<&str>) -> ! {
    let name = STUB.answered(asked);
    let Some(held) = STUB.load(&name) else {
        STUB.appears(&name);
        absent(&name);
    };
    let number = match version {
        None => held.versions.len(),
        Some(version) => usize::from_str_radix(version, 16).unwrap_or(0),
    };
    if number == 0 || number > held.versions.len() {
        absent(&name);
    }
    if version.is_none() {
        STUB.moves(&name);
    }
    answer(&bundle(vault, &held, number))
}

fn absent(name: &str) -> ! {
    let message = format!(
        "A secret with (name/id) {name} was not found in this key vault. If you recently deleted this secret you may be able to recover it using the correct recovery command."
    );
    fail(
        3,
        &format!("ERROR: (SecretNotFound) {message}\nCode: SecretNotFound\nMessage: {message}"),
    )
}

fn set(vault: &str, name: &str) -> ! {
    let Ok(text) = String::from_utf8(STUB.body()) else {
        fail(
            1,
            "ERROR: Unable to decode file '/dev/stdin' with 'utf-8' encoding.",
        );
    };
    if STUB.switch("DELETED").is_some() {
        fail(
            1,
            &format!(
                "ERROR: (Conflict) Secret {name} is currently in a deleted but recoverable state, and its name cannot be reused; in this state, the secret can only be recovered or purged.\nCode: Conflict\nInner error: {{\n    \"code\": \"ObjectIsDeletedButRecoverable\"\n}}"
            ),
        );
    }
    let read = text.replace("\r\n", "\n").replace('\r', "\n");
    let number = STUB.add(name, read.into_bytes());
    match STUB.load(name) {
        Some(held) => answer(&bundle(vault, &held, number)),
        None => fail(2, "(stub) the spool could not be written"),
    }
}

fn list(vault: &str) -> ! {
    let secrets: Vec<serde_json::Value> = STUB
        .names()
        .iter()
        .map(|name| {
            json!({
                "attributes": { "enabled": true },
                "id": format!("https://{vault}.vault.azure.net/secrets/{name}"),
                "name": name,
            })
        })
        .collect();
    answer(&json!(secrets))
}
