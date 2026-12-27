//! A `curl` that answers as Fly.io's Machines API for app secrets, as
//! Cloudflare's API for Secrets Store, as GitLab's API for CI/CD variables and
//! as Heroku's Platform API for config vars, whose behaviour is asserted rather
//! than assumed.
//!
//! # Where its fidelity comes from
//!
//! The configuration it reads on standard input is parsed the way
//! `src/tool_parsecfg.c` parses it at curl 8.22.0: one option per line, a
//! parameter in double quotes with the escapes `\\`, `\"`, `\t`, `\n`, `\r` and
//! `\v`. `variable = "%NAME"` and `expand-<option>` are `src/var.c`'s, with its
//! message and exit status 2 for a variable that is not set.
//! `secret_store::create_only`'s own tests hold the same configuration to the
//! real curl over loopback.
//!
//! Fly's endpoints, their statuses and the members of their answers are those
//! of the Machines API's `OpenAPI` document,
//! <https://docs.fly.io/api/machines/openapi.json> (`info.version` 1.0, last
//! modified 2026-12-21, read on 2026-12-25): `GET /v1/apps/{app}/secrets`
//! answers 200 with names and digests and no value, and `POST
//! /v1/apps/{app}/secrets/{name}/create` answers 201 with the value, or 409
//! where the name exists.
//!
//! Cloudflare's are those of <https://developers.cloudflare.com/api/resources/secrets_store/>
//! (`info.version` 4.0.0, read on 2026-12-26): the envelope, pages of at most
//! 100, and secrets without their values. A create of a name that exists
//! answers 400 with code 1003 and `secret_name_already_exists: <name>`, which
//! the reference does not say and
//! <https://github.com/notationlabs/notation/pull/124> and
//! <https://github.com/wildbitca/provider-upjet-cloudflare/pull/44> report from
//! the service.
//!
//! GitLab's and Heroku's are in `curl_stub/gitlab.rs` and `curl_stub/heroku.rs`,
//! each with its sources and switches.
//!
//! Every other error text is this stub's own, and no service is observed by any
//! check.
//!
//! # What it enforces rather than records
//!
//! - The argument vector is `--disable --version` or `--disable --config -`.
//! - No argument, environment variable or configuration line but `data-raw`
//!   carries a line of the spool's `forbidden` file, and the token is in no
//!   argument and no configuration line.
//! - Any option safix does not write fails, `insecure` and `location` among
//!   them, and so does any host but the four services', and a token sent to
//!   another service's.
//! - Any request but the ones the target's own header names fails: an endpoint
//!   that replaces without a condition, or deletes, is never reached.
//!
//! # Switches
//!
//! - `SAFIX_CURL_STUB_VERSION=<version>`: the version it says it is.
//! - `SAFIX_CURL_STUB_REFUSES_TOKEN`: every request is answered 401.
//! - `SAFIX_CURL_STUB_APPEARS=<name>=<value>`: after a listing, another writer
//!   creates the name.
//! - `SAFIX_CURL_STUB_FAILS=<name>=<status>`: a create of that name is
//!   answered with that status and an error quoting the request.

#[path = "curl_stub/gitlab.rs"]
mod gitlab;
#[path = "curl_stub/heroku.rs"]
mod heroku;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

const SPOOL: &str = "SAFIX_CURL_STUB_SPOOL";
const SWITCHES: &str = "SAFIX_CURL_STUB_";
const FLY: &str = "https://api.machines.dev";
const CLOUDFLARE: &str = "https://api.cloudflare.com/client/v4";
const GITLAB: &str = "https://gitlab.example.com/api/v4";
const HEROKU: &str = "https://api.heroku.com";

/// The variable each service's token is read from.
const TOKENS: [(&str, &str); 4] = [
    (FLY, "FLY_API_TOKEN"),
    (CLOUDFLARE, "CLOUDFLARE_API_TOKEN"),
    (GITLAB, "GITLAB_TOKEN"),
    (HEROKU, "HEROKU_API_KEY"),
];

/// The secrets one app or store holds, by name.
type Held = BTreeMap<String, String>;

fn main() -> ! {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    record("argv", &arguments.join(" "));
    let forbidden = forbidden();
    let refuse = |place: &str, text: &str| {
        if forbidden.iter().any(|value| text.contains(value)) {
            fail(2, &format!("(stub) {place} carries a value"));
        }
    };
    for argument in &arguments {
        refuse("an argument", argument);
        refuse_the_token("an argument", argument);
    }
    for (name, held) in std::env::vars().filter(|(name, _)| !name.starts_with(SWITCHES)) {
        refuse(&format!("the environment variable {name}"), &held);
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--disable", "--version"] => {
            let version = named("SAFIX_CURL_STUB_VERSION").unwrap_or("8.22.0".to_owned());
            println!("curl {version} (x86_64-pc-linux-gnu) libcurl/{version}");
            std::process::exit(0);
        }
        ["--disable", "--config", "-"] => {}
        _ => fail(2, "(stub) safix runs curl with no other argument vector"),
    }

    let mut config = String::new();
    if std::io::stdin().read_to_string(&mut config).is_err() {
        fail(26, "cannot read config from '<stdin>'");
    }
    let mut request = Request::default();
    for (index, line) in config.lines().enumerate() {
        let (option, parameter) = split(line);
        if option != "data-raw" {
            refuse(&format!("the option {option}"), line);
        }
        refuse_the_token(&format!("the option {option}"), line);
        request.take(index.saturating_add(1), option, &parameter);
    }
    request.answer()
}

#[derive(Default)]
struct Request {
    variables: BTreeMap<String, String>,
    method: Option<String>,
    url: String,
    authorization: String,
    json: bool,
    /// Every other request header, whole.
    headers: Vec<String>,
    body: Option<String>,
    write_out: String,
}

impl Request {
    fn take(&mut self, line: usize, option: &str, parameter: &str) {
        match option {
            "silent" | "show-error" | "max-time" => {}
            "variable" => {
                let name = parameter
                    .strip_prefix('%')
                    .unwrap_or_else(|| fail(2, "(stub) safix imports variables and sets none"));
                let Ok(held) = std::env::var(name) else {
                    fail(
                        2,
                        &format!(
                            "curl: Variable '{name}' import fail, not set\n\
                             curl: <stdin>:{line} config file option 'variable' variable expansion failure\n\
                             curl: option --config: variable expansion failure"
                        ),
                    );
                };
                self.variables.insert(name.to_owned(), held);
            }
            "expand-header" => {
                let mut header = parameter.to_owned();
                for (name, held) in &self.variables {
                    header = header.replace(&format!("{{{{{name}:trim}}}}"), held.trim());
                }
                let Some(token) = header.strip_prefix("Authorization: ") else {
                    fail(2, "(stub) the one expanded header is Authorization");
                };
                token.clone_into(&mut self.authorization);
            }
            "header" if parameter == "Content-Type: application/json" => self.json = true,
            "header" => self.headers.push(parameter.to_owned()),
            "request" => self.method = Some(parameter.to_owned()),
            "url" => parameter.clone_into(&mut self.url),
            "write-out" => parameter.clone_into(&mut self.write_out),
            "data-raw" => self.body = Some(parameter.to_owned()),
            _ => fail(2, &format!("(stub) safix never writes the option {option}")),
        }
    }

    fn answer(self) -> ! {
        let method = self.method.clone().unwrap_or("GET".to_owned());
        let Some((host, token, path)) = TOKENS
            .iter()
            .find_map(|(host, token)| Some((*host, *token, self.url.strip_prefix(host)?)))
        else {
            fail(
                6,
                &format!("curl: (6) Could not resolve host: {}", self.url),
            );
        };
        record("requests", &format!("{method} {path}"));
        if named("SAFIX_CURL_STUB_REFUSES_TOKEN").is_some()
            || self.authorization != format!("Bearer {}", named(token).unwrap_or_default())
        {
            self.respond(401, &serde_json::json!({ "error": "unauthorized" }));
        }
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<&str> = path.split('/').skip(1).collect();
        match host {
            GITLAB => gitlab::answer(&self, &method, &parts, query),
            HEROKU => heroku::answer(&self, &method, &parts),
            _ if !self.headers.is_empty() => fail(2, "(stub) this service is sent no such header"),
            _ => {}
        }
        match (host, method.as_str(), parts.as_slice(), &self.body) {
            (FLY, "GET", ["v1", "apps", app, "secrets"], None) => self.fly_list(app),
            (FLY, "POST", ["v1", "apps", app, "secrets", name, "create"], Some(body))
                if self.json =>
            {
                self.fly_create(app, name, body)
            }
            (
                CLOUDFLARE,
                "GET",
                [
                    "accounts",
                    account,
                    "secrets_store",
                    "stores",
                    store,
                    "secrets",
                ],
                None,
            ) => self.cloudflare_list(&format!("{account}%{store}"), query),
            (
                CLOUDFLARE,
                "POST",
                [
                    "accounts",
                    account,
                    "secrets_store",
                    "stores",
                    store,
                    "secrets",
                ],
                Some(body),
            ) if self.json => self.cloudflare_create(&format!("{account}%{store}"), body),
            _ => fail(2, &format!("(stub) safix never requests {method} {path}")),
        }
    }

    fn fly_list(&self, app: &str) -> ! {
        let Some(held) = load::<Held>(app) else {
            self.respond(404, &serde_json::json!({ "error": "app not found" }));
        };
        let secrets: Vec<serde_json::Value> = held
            .keys()
            .map(|name| serde_json::json!({ "name": name, "digest": "b9e37b7b239ee4ae" }))
            .collect();
        another_writer(app, held);
        self.respond(200, &serde_json::json!({ "secrets": secrets }))
    }

    fn fly_create(&self, app: &str, name: &str, body: &str) -> ! {
        if let Some(status) = failing(name) {
            self.respond(status, &serde_json::json!({ "error": body }));
        }
        let Some(mut held) = load::<Held>(app) else {
            self.respond(404, &serde_json::json!({ "error": "app not found" }));
        };
        let sent: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let value = text(&sent, "value");
        if value.is_empty() {
            self.respond(400, &serde_json::json!({ "error": "value is required" }));
        }
        if held.contains_key(name) {
            self.respond(
                409,
                &serde_json::json!({ "error": "secret already exists" }),
            );
        }
        held.insert(name.to_owned(), value.clone());
        store(app, &held);
        self.respond(
            201,
            &serde_json::json!({ "name": name, "value": value, "digest": "b9e3", "version": 7 }),
        )
    }

    fn cloudflare_list(&self, holder: &str, query: &str) -> ! {
        let Some(held) = load::<Held>(holder) else {
            self.cloudflare_refuse(404, 1000, "not_found");
        };
        let asked = |name: &str, default: usize| {
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                .and_then(|held| held.parse().ok())
                .unwrap_or(default)
        };
        let per_page = asked("per_page", 20).min(100);
        let result: Vec<serde_json::Value> = held
            .keys()
            .skip(asked("page", 1).saturating_sub(1).saturating_mul(per_page))
            .take(per_page)
            .map(|name| cloudflare_secret(name, "active"))
            .collect();
        let pages = held.len().div_ceil(per_page);
        another_writer(holder, held);
        self.respond(
            200,
            &serde_json::json!({
                "success": true, "errors": [], "messages": [], "result": result,
                "result_info": { "per_page": per_page, "total_pages": pages },
            }),
        )
    }

    fn cloudflare_create(&self, holder: &str, body: &str) -> ! {
        let sent: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let [secret] = sent.as_array().map(Vec::as_slice).unwrap_or_default() else {
            self.cloudflare_refuse(400, 1001, "invalid_json_body");
        };
        let (name, value) = (text(secret, "name"), text(secret, "value"));
        record("scopes", &secret["scopes"].to_string());
        if let Some(status) = failing(&name) {
            self.cloudflare_refuse(status, 1003, body);
        }
        let Some(mut held) = load::<Held>(holder) else {
            self.cloudflare_refuse(404, 1000, "not_found");
        };
        if held.contains_key(&name) {
            self.cloudflare_refuse(400, 1003, &format!("secret_name_already_exists: {name}"));
        }
        held.insert(name.clone(), value);
        store(holder, &held);
        self.respond(
            200,
            &serde_json::json!({
                "success": true, "errors": [], "messages": [],
                "result": [cloudflare_secret(&name, "pending")],
            }),
        )
    }

    fn cloudflare_refuse(&self, status: u16, code: u64, message: &str) -> ! {
        self.respond(
            status,
            &serde_json::json!({
                "success": false, "errors": [{ "code": code, "message": message }],
                "messages": [], "result": null,
            }),
        )
    }

    fn respond(&self, status: u16, body: &serde_json::Value) -> ! {
        self.respond_with(status, &[], body)
    }

    fn respond_with(&self, status: u16, headers: &[(&str, &str)], body: &serde_json::Value) -> ! {
        let mut written = self.write_out.replace("%{http_code}", &status.to_string());
        for (name, value) in headers {
            written = written.replace(&format!("%header{{{name}}}"), value);
        }
        for name in ["etag", "x-next-page"] {
            written = written.replace(&format!("%header{{{name}}}"), "");
        }
        print!("{body}{written}");
        let _ = std::io::stdout().flush();
        std::process::exit(0);
    }
}

/// What the API says of a secret, which never includes its value.
fn cloudflare_secret(name: &str, status: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "3fd85f74b32742f1bff64a85009dda07", "name": name, "status": status,
        "store_id": "023e105f4ecef8ad9ca31a8372d0c353", "scopes": ["workers"], "comment": "",
        "created": "2026-12-26T00:00:00Z", "modified": "2026-12-26T00:00:00Z",
    })
}

/// Create the name the switch names, as another writer would.
fn another_writer(holder: &str, mut held: Held) {
    if let Some(rule) = named("SAFIX_CURL_STUB_APPEARS")
        && let Some((name, value)) = rule.split_once('=')
    {
        held.insert(name.to_owned(), value.to_owned());
        store(holder, &held);
    }
}

/// The status the switch answers a create of this name with.
fn failing(name: &str) -> Option<u16> {
    let rule = named("SAFIX_CURL_STUB_FAILS")?;
    let (failing, status) = rule.split_once('=')?;
    (failing == name).then(|| {
        status
            .parse()
            .unwrap_or_else(|_| fail(2, "(stub) the status to fail with is no number"))
    })
}

fn text(document: &serde_json::Value, member: &str) -> String {
    document
        .get(member)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// An option and its parameter, unquoted as curl unquotes it.
fn split(line: &str) -> (&str, String) {
    let (option, rest) = line.split_once(" = ").unwrap_or((line, ""));
    let Some(quoted) = rest.strip_prefix('"') else {
        return (option, rest.to_owned());
    };
    let mut parameter = String::new();
    let mut letters = quoted.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '"' => break,
            '\\' => parameter.extend(letters.next().map(|escaped| match escaped {
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                'v' => '\u{b}',
                other => other,
            })),
            other => parameter.push(other),
        }
    }
    (option, parameter)
}

fn refuse_the_token(place: &str, text: &str) {
    if TOKENS
        .iter()
        .filter_map(|(_, token)| named(token))
        .any(|token| text.contains(&token))
    {
        fail(2, &format!("(stub) {place} carries the token"));
    }
}

fn forbidden() -> Vec<String> {
    std::fs::read_to_string(spool().join("forbidden"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn load<T: serde::de::DeserializeOwned>(holder: &str) -> Option<T> {
    serde_json::from_str(&std::fs::read_to_string(spool().join("held").join(holder)).ok()?).ok()
}

fn store<T: serde::Serialize>(holder: &str, held: &T) {
    let _ = std::fs::write(
        spool().join("held").join(holder),
        serde_json::to_string(held).unwrap_or_default(),
    );
}

fn spool() -> PathBuf {
    PathBuf::from(named(SPOOL).unwrap_or_else(|| fail(2, &format!("{SPOOL} names no directory"))))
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

fn fail(code: i32, message: &str) -> ! {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{message}\n").as_bytes());
    std::process::exit(code);
}
