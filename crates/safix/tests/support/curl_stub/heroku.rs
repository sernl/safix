//! Heroku's Platform API for the config vars and releases of an app.
//!
//! Its paths, statuses and members are those of
//! <https://devcenter.heroku.com/articles/platform-api-reference>: a `PATCH`
//! sets the vars it names and answers with all of them, `If-Match` with another
//! `ETag` is answered 412, a list takes a `Range` and answers part of itself
//! with 206, and `GET /apps/{app}/releases/{version}/config-vars` gives the vars
//! of a release. That a changed var makes one release is from
//! <https://devcenter.heroku.com/articles/config-vars>. That `If-Match` is
//! enforced on this path, and that a `PATCH` naming no var makes no release, are
//! this stub's own assumptions, which no check has observed.
//!
//! What an app holds is `releases`, the vars each release had, the newest last.
//!
//! # Switches
//!
//! - `SAFIX_CURL_STUB_FORBIDS`: the token may not read the app.
//! - `SAFIX_CURL_STUB_IGNORES_IF_MATCH=all|given`: no condition is enforced, or
//!   only one naming an `ETag` that was never given.
//! - `SAFIX_CURL_STUB_MEANWHILE=<moment>:<name>=<value>`: another writer sets
//!   the var once, or removes it where the value is empty. The moments are
//!   `read`, after the vars were first read, and `check`, after a change's
//!   condition was checked and before it is made.
//! - `SAFIX_CURL_STUB_FAILS=<name>=<status>`: a change of the var is answered so,
//!   quoting the request.
//! - `SAFIX_CURL_STUB_TRIMS`: a change stores a value without its last line
//!   break.
//! - `SAFIX_CURL_STUB_NO_RELEASE`: a change makes no release.
//! - `SAFIX_CURL_STUB_NO_ETAG`: an answer carries no `ETag`.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Request, fail, failing, load, named, record, spool, store};

type Vars = BTreeMap<String, String>;

#[derive(Serialize, Deserialize)]
struct App {
    releases: Vec<Vars>,
}

impl App {
    fn vars(&self) -> Vars {
        self.releases.last().cloned().unwrap_or_default()
    }

    fn set(&mut self, name: &str, value: Option<&str>) {
        let mut vars = self.vars();
        match value {
            Some(value) => vars.insert(name.to_owned(), value.to_owned()),
            None => vars.remove(name),
        };
        self.releases.push(vars);
    }
}

pub fn answer(request: &Request, method: &str, parts: &[&str]) -> ! {
    let header = |name: &str| {
        request
            .headers
            .iter()
            .find_map(|header| header.strip_prefix(name)?.strip_prefix(": "))
    };
    if header("Accept") != Some("application/vnd.heroku+json; version=3") {
        fail(2, "(stub) a request to Heroku names version 3");
    }
    let ["apps", app, rest @ ..] = parts else {
        fail(2, "(stub) safix never requests this path of Heroku's");
    };
    if named("SAFIX_CURL_STUB_FORBIDS").is_some() {
        request.respond(
            403,
            &json!({ "id": "forbidden", "message": "You do not have access to the app." }),
        );
    }
    let Some(held) = load::<App>(app) else {
        request.respond(
            404,
            &json!({ "id": "not_found", "message": "Couldn't find that app." }),
        );
    };
    match (method, rest, &request.body) {
        ("GET", ["config-vars"], None) => {
            let vars = held.vars();
            meanwhile("read", app, held);
            shown(request, &vars)
        }
        ("GET", ["releases"], None) => {
            if header("Range") != Some("version ..; order=desc,max=1") {
                fail(2, "(stub) safix asks for the newest release alone");
            }
            let version = held.releases.len();
            let status = if version > 1 { 206 } else { 200 };
            request.respond(status, &json!([{ "version": version, "current": true }]))
        }
        ("GET", ["releases", version, "config-vars"], None) => {
            let vars = version
                .parse::<usize>()
                .ok()
                .and_then(|version| held.releases.get(version.checked_sub(1)?));
            match vars {
                Some(vars) => shown(request, vars),
                None => request.respond(404, &json!({ "id": "not_found" })),
            }
        }
        ("PATCH", ["config-vars"], Some(body)) if request.json => {
            let Some(condition) = header("If-Match") else {
                fail(2, "(stub) safix changes no var without a condition");
            };
            change(request, app, held, condition, body)
        }
        _ => fail(
            2,
            &format!("(stub) safix never sends Heroku a {method} here"),
        ),
    }
}

fn change(request: &Request, app: &str, mut held: App, condition: &str, body: &str) -> ! {
    let Ok(Value::Object(sent)) = serde_json::from_str::<Value>(body) else {
        request.respond(400, &json!({ "id": "bad_request" }));
    };
    record(
        "changes",
        &sent
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" "),
    );
    if sent.values().any(|value| !value.is_string()) {
        fail(2, "(stub) safix sets a var to text and removes none");
    }
    let ignored = named("SAFIX_CURL_STUB_IGNORES_IF_MATCH").unwrap_or_default();
    let never_given = condition == "\"00000000000000000000000000000000\"";
    let enforced = match ignored.as_str() {
        "all" => false,
        "given" => never_given,
        _ => true,
    };
    if enforced && condition != etag(&held.vars()) {
        request.respond(
            412,
            &json!({ "id": "precondition_failed", "message": "Precondition Failed" }),
        );
    }
    if let Some(status) = sent.keys().find_map(|name| failing(name)) {
        request.respond(status, &json!({ "id": "invalid_params", "message": body }));
    }
    if !sent.is_empty() {
        held = meanwhile("check", app, held);
        let mut vars = held.vars();
        for (name, value) in &sent {
            let mut value = value.as_str().unwrap_or_default();
            if named("SAFIX_CURL_STUB_TRIMS").is_some() {
                value = value.trim_end_matches('\n');
            }
            vars.insert(name.clone(), value.to_owned());
        }
        if named("SAFIX_CURL_STUB_NO_RELEASE").is_some() {
            held.releases.pop();
        }
        held.releases.push(vars);
        store(app, &held);
    }
    shown(request, &held.vars())
}

/// Let the other writer the switch names act, once, at this moment.
fn meanwhile(moment: &str, app: &str, mut held: App) -> App {
    let rule = named("SAFIX_CURL_STUB_MEANWHILE").unwrap_or_default();
    let acted = spool().join("meanwhile");
    if let Some((name, value)) = rule
        .strip_prefix(moment)
        .and_then(|rule| rule.strip_prefix(':')?.split_once('='))
        && !acted.exists()
    {
        let _ = std::fs::write(acted, "");
        held.set(name, Some(value).filter(|value| !value.is_empty()));
        store(app, &held);
    }
    held
}

fn shown(request: &Request, vars: &Vars) -> ! {
    let etag = etag(vars);
    let headers: &[(&str, &str)] = if named("SAFIX_CURL_STUB_NO_ETAG").is_some() {
        &[]
    } else {
        &[("etag", &etag)]
    };
    request.respond_with(200, headers, &json!(vars))
}

fn etag(vars: &Vars) -> String {
    let mut hasher = DefaultHasher::new();
    vars.hash(&mut hasher);
    format!("\"{:032x}\"", hasher.finish())
}
