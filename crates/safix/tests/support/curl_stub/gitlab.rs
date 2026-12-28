//! GitLab's API for the CI/CD variables of a project or a group.
//!
//! Its statuses, messages and members are those of GitLab's own source on its
//! default branch: `lib/api/ci/variables.rb`, `lib/api/group_variables.rb`,
//! `lib/api/entities/ci/variable.rb`, `lib/api/helpers.rb`,
//! `app/models/ci/variable.rb` and `app/models/concerns/ci/maskable.rb`. So a
//! missing variable, a missing project and a refused token differ as they do
//! there, a hidden variable comes back with a `null` value, and a create of a
//! taken key and scope is answered 400.
//!
//! What a project holds is one object per variable, by `<key>@<scope>`.
//!
//! # Switches
//!
//! - `SAFIX_CURL_STUB_FORBIDS`: the token may not manage variables.
//! - `SAFIX_CURL_STUB_APPEARS=<key>@<scope>=<value>`: after a read that found
//!   nothing, another writer creates the variable.
//! - `SAFIX_CURL_STUB_FAILS=<key>=<status>`: a create is answered so, quoting
//!   the request.
//! - `SAFIX_CURL_STUB_DROPS=<parameter>`: a create ignores the parameter, as a
//!   GitLab that does not know it would.
//! - `SAFIX_CURL_STUB_TRIMS`: a create stores the value without its last line
//!   break.
//! - `SAFIX_CURL_STUB_BREAKS_AT=<page>`: that page of a listing is answered 500.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Request, fail, failing, load, named, store};

type Variables = BTreeMap<String, Value>;

pub fn answer(request: &Request, method: &str, parts: &[&str], query: &str) -> ! {
    if !request.headers.is_empty() {
        fail(2, "(stub) GitLab is sent no such header");
    }
    let (kind, id, key) = match parts {
        [kind @ ("projects" | "groups"), id, "variables"] => (*kind, *id, None),
        [kind @ ("projects" | "groups"), id, "variables", key] => (*kind, *id, Some(*key)),
        _ => fail(2, "(stub) safix never requests this path of GitLab's"),
    };
    let said = |message: Value| json!({ "message": message });
    if named("SAFIX_CURL_STUB_FORBIDS").is_some() {
        request.respond(403, &said(json!("403 Forbidden")));
    }
    let holder = format!("{kind}%{}", decoded(id).replace('/', "%"));
    let missing = if kind == "groups" {
        "404 Group Not Found"
    } else {
        "404 Project Not Found"
    };
    let Some(held) = load::<Variables>(&holder) else {
        request.respond(404, &said(json!(missing)));
    };
    match (method, key, &request.body) {
        ("GET", Some(key), None) => read(request, kind, &holder, held, key, query),
        ("GET", None, None) => list(request, &held, query),
        ("POST", None, Some(body)) if request.json => create(request, &holder, held, body),
        _ => fail(
            2,
            &format!("(stub) safix never sends GitLab a {method} here"),
        ),
    }
}

fn read(
    request: &Request,
    kind: &str,
    holder: &str,
    mut held: Variables,
    key: &str,
    query: &str,
) -> ! {
    let Some(scope) = query.strip_prefix("filter%5Benvironment_scope%5D=") else {
        fail(2, "(stub) a variable is read by its key and its scope");
    };
    if let Some(found) = held.get(&format!("{key}@{}", decoded(scope))) {
        request.respond(200, &shown(found));
    }
    if let Some((address, value)) = named("SAFIX_CURL_STUB_APPEARS")
        .as_deref()
        .and_then(|rule| rule.split_once('='))
        && let Some((key, scope)) = address.split_once('@')
    {
        held.insert(
            address.to_owned(),
            json!({
                "key": key, "environment_scope": scope, "value": value,
                "variable_type": "env_var", "protected": false, "masked": false,
                "hidden": false, "raw": true,
            }),
        );
        store(holder, &held);
    }
    let resource = if kind == "groups" {
        "GroupVariable"
    } else {
        "Variable"
    };
    request.respond(
        404,
        &json!({ "message": format!("404 {resource} Not Found") }),
    )
}

fn list(request: &Request, held: &Variables, query: &str) -> ! {
    let asked = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .and_then(|number| number.parse::<usize>().ok())
            .unwrap_or_else(|| fail(2, "(stub) a listing names its page and its size"))
    };
    let (page, size) = (asked("page"), asked("per_page").min(100));
    if named("SAFIX_CURL_STUB_BREAKS_AT").is_some_and(|broken| broken == page.to_string()) {
        request.respond(500, &json!({ "message": "500 Internal Server Error" }));
    }
    let found: Vec<Value> = held
        .values()
        .skip(page.saturating_sub(1).saturating_mul(size))
        .take(size)
        .map(shown)
        .collect();
    let next = if page.saturating_mul(size) < held.len() {
        page.saturating_add(1).to_string()
    } else {
        String::new()
    };
    request.respond_with(200, &[("x-next-page", &next)], &json!(found))
}

fn create(request: &Request, holder: &str, mut held: Variables, body: &str) -> ! {
    let mut sent: Value = serde_json::from_str(body).unwrap_or_default();
    let Some(document) = sent.as_object_mut() else {
        request.respond(400, &json!({ "error": "key is missing, value is missing" }));
    };
    if let Some(dropped) = named("SAFIX_CURL_STUB_DROPS") {
        document.remove(&dropped);
    }
    let text = |name: &str, default: &str| {
        document
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    let flag = |name: &str| document.get(name) == Some(&Value::Bool(true));
    let (key, scope) = (text("key", ""), text("environment_scope", "*"));
    let mut value = text("value", "");
    let hidden = flag("masked_and_hidden");
    let masked = hidden || flag("masked");
    if let Some(status) = failing(&key) {
        request.respond(status, &json!({ "message": { "value": [body] } }));
    }
    if held.contains_key(&format!("{key}@{scope}")) {
        request.respond(
            400,
            &json!({ "message": { "key": [format!("({key}) has already been taken")] } }),
        );
    }
    if masked && (value.chars().count() < 8 || value.contains([' ', '\n', '\t', '\r'])) {
        fail(2, "(stub) safix sent a value GitLab does not mask");
    }
    if named("SAFIX_CURL_STUB_TRIMS").is_some() {
        value.truncate(value.trim_end_matches('\n').len());
    }
    let made = json!({
        "key": key, "environment_scope": scope, "value": value,
        "variable_type": text("variable_type", "env_var"),
        "protected": flag("protected"), "masked": masked, "hidden": hidden,
        "raw": flag("raw"), "description": null,
    });
    held.insert(format!("{key}@{scope}"), made.clone());
    store(holder, &held);
    request.respond(201, &shown(&made))
}

/// A variable as the API gives it, a hidden one without its value.
fn shown(variable: &Value) -> Value {
    let mut variable = variable.clone();
    if variable.get("hidden") == Some(&Value::Bool(true))
        && let Some(variable) = variable.as_object_mut()
    {
        variable.insert("value".to_owned(), Value::Null);
    }
    variable
}

fn decoded(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        let escaped = after
            .get(..2)
            .filter(|_| *first == b'%')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        rest = if let Some(byte) = escaped {
            bytes.push(byte);
            after.get(2..).unwrap_or_default()
        } else {
            bytes.push(*first);
            after
        };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
