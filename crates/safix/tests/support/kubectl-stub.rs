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
//! A Secret is the spool's `<namespace>.<name>.json`, whose `resourceVersion` is
//! 1 where the file names none and one more after each write. Switches: `down`, no
//! server answers; `unauthorized`, a Secret may not be read; `lossy`, a write
//! stores another value than it was sent; `unversioned`, a Secret comes without
//! a `resourceVersion`; `meanwhile`, whose first line names a Secret and whose
//! rest replaces it, or removes it where there is none, once it was next read;
//! `after-write`, the same with data laid over the Secret's once it was next
//! written.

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
            if let Some(mut held) = held(namespace, name) {
                if switched("unversioned")
                    && let Some(metadata) = held.get_mut("metadata").and_then(Value::as_object_mut)
                {
                    metadata.remove("resourceVersion");
                }
                println!("{held}");
            }
            meanwhile(namespace, name);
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
            let Some(version) = sent.pointer("/metadata/resourceVersion") else {
                fail(
                    2,
                    "a patch without a resourceVersion overwrites whatever is there",
                );
            };
            if secret.pointer("/metadata/resourceVersion") != Some(version) {
                fail(
                    1,
                    &format!(
                        "Error from server (Conflict): Operation cannot be fulfilled on secrets \"{name}\": the object has been modified; please apply your changes to the latest version and try again"
                    ),
                );
            }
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
    let mut secret: Value = serde_json::from_str(&text).ok()?;
    lay(&mut secret, "metadata", |metadata| {
        metadata
            .entry("resourceVersion")
            .or_insert_with(|| json!("1"));
    });
    Some(secret)
}

/// Change one part of a Secret, an object that is made where there is none.
fn lay(secret: &mut Value, part: &str, change: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    if let Some(part) = secret.as_object_mut().and_then(|secret| {
        secret
            .entry(part)
            .or_insert_with(|| json!({}))
            .as_object_mut()
    }) {
        change(part);
    }
}

fn versioned(secret: &mut Value, version: u64) {
    lay(secret, "metadata", |metadata| {
        metadata.insert("resourceVersion".to_owned(), json!(version.to_string()));
    });
}

/// Let another writer act on the Secret just read, once.
fn meanwhile(namespace: &str, name: &str) {
    let switch = spool::path("meanwhile");
    let Ok(rule) = std::fs::read_to_string(&switch) else {
        return;
    };
    let (named, theirs) = rule.split_once('\n').unwrap_or((&rule, ""));
    if named != name {
        return;
    }
    let _ = std::fs::remove_file(switch);
    let file = spool::path(&format!("{namespace}.{name}.json"));
    let _ = if theirs.is_empty() {
        std::fs::remove_file(file)
    } else {
        std::fs::write(file, theirs)
    };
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
    let version = held(namespace, name)
        .and_then(|held| {
            held.pointer("/metadata/resourceVersion")?
                .as_str()?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);
    versioned(&mut secret, version.saturating_add(1));
    let _ = std::fs::write(
        spool::path(&format!("{namespace}.{name}.json")),
        secret.to_string(),
    );
    append("mutations", &format!("{namespace}/{name}"));
    let after = spool::path("after-write");
    if let Some((named, theirs)) = std::fs::read_to_string(&after)
        .ok()
        .as_deref()
        .and_then(|rule| rule.split_once('\n'))
        && named == name
        && let Ok(Value::Object(theirs)) = serde_json::from_str(theirs)
    {
        let _ = std::fs::remove_file(after);
        lay(&mut secret, "data", |data| data.extend(theirs));
        versioned(&mut secret, version.saturating_add(2));
        let _ = std::fs::write(
            spool::path(&format!("{namespace}.{name}.json")),
            secret.to_string(),
        );
    }
    println!("secret/{name}");
}
