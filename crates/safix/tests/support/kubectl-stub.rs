//! A `kubectl` holding Secrets in a scratch directory.
//!
//! Its answers are those of kubectl 1.37.2, the version this flake pins, against
//! an HTTP double of the API server: an absent Secret with `--ignore-not-found` prints
//! nothing and exits 0; a context that is not there exits 1 saying `error:
//! context "x" does not exist`; a server that is not there exits 1 saying `The
//! connection to the server … was refused`; `create` and `patch` with
//! `--output=name` print `secret/<name>`. `kubernetes_cli.rs` keeps them true by
//! driving the real command against such a double. The wording of a server's own
//! refusals is Kubernetes' published wording and was not observed.
//!
//! A Secret is the spool's `<namespace>.<name>.json`. Switches: `down`, no
//! server answers; `unauthorized`, a Secret may not be read; `lossy`, a write
//! stores another value than it was sent.

mod spool;

use std::io::Read as _;

use serde_json::{Value, json};
use spool::{append, fail, switched};

fn main() {
    let arguments = spool::arguments();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--context", "fixture", "get", "--raw=/version"] => {
            if switched("down") {
                fail(
                    1,
                    "The connection to the server 127.0.0.1:6443 was refused - did you specify the right host or port?",
                );
            }
            println!("{{}}");
        }
        ["--context", context, "get", "--raw=/version"] => {
            fail(1, &format!("error: context \"{context}\" does not exist"));
        }
        [
            "--context",
            "fixture",
            "--namespace",
            namespace,
            "get",
            "secret",
            name,
            "--output=json",
            "--ignore-not-found",
        ] => {
            if switched("unauthorized") {
                fail(
                    1,
                    &format!(
                        "Error from server (Forbidden): secrets \"{name}\" is forbidden: User \"alice\" cannot get resource \"secrets\""
                    ),
                );
            }
            if let Some(held) = held(namespace, name) {
                println!("{held}");
            }
        }
        [
            "--context",
            "fixture",
            "--namespace",
            namespace,
            "create",
            "--validate=false",
            "--filename=-",
            "--output=name",
        ] => {
            let sent = sent();
            let name = sent
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if held(namespace, name).is_some() {
                fail(
                    1,
                    &format!(
                        "Error from server (AlreadyExists): secrets \"{name}\" already exists"
                    ),
                );
            }
            store(namespace, name, sent.clone());
        }
        [
            "--context",
            "fixture",
            "--namespace",
            namespace,
            "patch",
            "secret",
            name,
            "--type=merge",
            "--patch-file=/dev/stdin",
            "--output=name",
        ] => {
            let Some(mut secret) = held(namespace, name) else {
                fail(
                    1,
                    &format!("Error from server (NotFound): secrets \"{name}\" not found"),
                );
            };
            let sent = sent();
            for (part, contents) in sent.as_object().into_iter().flatten() {
                let held = secret.get_mut(part).and_then(Value::as_object_mut);
                let sent = contents.as_object().cloned();
                if let (Some(held), Some(sent)) = (held, sent) {
                    held.extend(sent);
                }
            }
            store(namespace, name, secret);
        }
        _ => fail(2, "safix ran an invocation it never runs"),
    }
}

fn sent() -> Value {
    let mut body = String::new();
    let _ = std::io::stdin().read_to_string(&mut body);
    match serde_json::from_str(&body) {
        Ok(sent) => sent,
        Err(_) => fail(1, "error: unable to parse standard input"),
    }
}

fn held(namespace: &str, name: &str) -> Option<Value> {
    let text = std::fs::read_to_string(spool::path(&format!("{namespace}.{name}.json"))).ok()?;
    serde_json::from_str(&text).ok()
}

fn store(namespace: &str, name: &str, mut secret: Value) {
    if switched("lossy") {
        for (_, value) in secret
            .get_mut("data")
            .and_then(Value::as_object_mut)
            .into_iter()
            .flatten()
        {
            *value = json!("bG9zdA==");
        }
    }
    let _ = std::fs::write(
        spool::path(&format!("{namespace}.{name}.json")),
        secret.to_string(),
    );
    append("mutations", &format!("{namespace}/{name}"));
    println!("secret/{name}");
}
