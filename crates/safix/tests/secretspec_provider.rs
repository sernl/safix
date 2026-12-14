//! `safix provider`: the secretspec endpoint, driven over its pipes with
//! literal frames, against a repository declaring in `safix.toml` and the real
//! sops and age.
//!
//! Each session is driven one request at a time, reading the response before
//! the next frame, because the endpoint treats end of input as a disconnect
//! and owes nothing to a request still in flight.
//!
//! Severity drills, each observed with
//! `cargo test -p safix --test secretspec_provider` and then restored:
//! - resolving a declared entry the holder does not hold as `Resolved::Missing`
//!   turns `an_entry_the_holder_does_not_hold_is_permission_denied` red;
//! - decrypting in `provider.exists` turns `presence_decrypts_nothing` red;
//! - writing a refusal's prose rather than its code into the error message
//!   turns `no_canary_reaches_the_wire_or_stderr` red.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use harness::{Fixture, Run, real_sops, shim};
use serde_json::{Value, json};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring alice and bob, three entries alice holds in one
/// profile and one bob holds, a `staging` profile, and values for two of
/// alice's entries; the policy is written and everything is committed.
fn declared() -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ held_by = \"alice\", description = \"the API token\", default = \"CANARY-default\" }}\n\
         DB_PASSWORD = {{ held_by = \"alice\" }}\n\
         UNSET_KEY = {{ held_by = \"alice\" }}\n\
         BOB_ONLY = {{ held_by = \"bob\" }}\n\
         \n\
         [profiles.staging]\n\
         API_TOKEN = {{ held_by = \"alice\" }}\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    for (name, value) in [
        ("api_token", "CANARY-token-1"),
        ("db_password", "CANARY-password-2\nsecond line"),
    ] {
        run(&fixture, &["set", "alice", name], Some(value)).expect_success("set");
    }
    commit(&fixture, "values");
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

/// The configuration directory the endpoint and `provider allow` read.
fn config_home(fixture: &Fixture) -> PathBuf {
    fixture.work.join("config")
}

fn state_home(fixture: &Fixture) -> PathBuf {
    fixture.work.join("state")
}

/// The claim directory secretspec reads on this platform, under the fixture's
/// `HOME`: `XDG_CONFIG_HOME/secretspec/providers.d` on linux, and
/// `~/Library/Application Support/SecretSpec/providers.d` on darwin, which
/// reads no `XDG_CONFIG_HOME` at all.
fn claim_directory(fixture: &Fixture) -> PathBuf {
    if cfg!(target_os = "macos") {
        fixture
            .work
            .join("Library")
            .join("Application Support")
            .join("SecretSpec")
            .join("providers.d")
    } else {
        config_home(fixture).join("secretspec").join("providers.d")
    }
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    let config = config_home(fixture);
    let state = state_home(fixture);
    fixture.run_env(
        arguments,
        stdin,
        &[
            NO_NIX,
            ("XDG_CONFIG_HOME", config.to_str().unwrap()),
            ("XDG_STATE_HOME", state.to_str().unwrap()),
        ],
    )
}

fn allow(fixture: &Fixture) {
    let repository = fixture.repo.display().to_string();
    run(fixture, &["provider", "allow", &repository], None).expect_success("provider allow");
}

fn deadline() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(now.as_millis())
        .unwrap()
        .saturating_add(20_000)
}

/// One endpoint process, driven a request at a time.
struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    next: u64,
    wire: String,
}

impl Session {
    /// `safix provider` for `fixture`, with `extra` in its environment.
    fn start(fixture: &Fixture, extra: &[(&str, &str)]) -> Self {
        let mut command = fixture.command(&["provider"]);
        command
            .env(NO_NIX.0, NO_NIX.1)
            .env("XDG_CONFIG_HOME", config_home(fixture))
            .env("XDG_STATE_HOME", state_home(fixture))
            .envs(extra.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("could not start the endpoint");
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
            next: 1,
            wire: String::new(),
        }
    }

    /// Send one frame and read the one response it draws.
    fn exchange(&mut self, frame: &Value) -> Value {
        let mut text = frame.to_string();
        text.push('\n');
        let input = self.input.as_mut().unwrap();
        input.write_all(text.as_bytes()).unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        assert!(
            !line.is_empty(),
            "the endpoint closed without answering {frame}"
        );
        self.wire.push_str(&line);
        serde_json::from_str(&line).unwrap()
    }

    fn call(&mut self, method: &str, params: &Value) -> Value {
        let id = self.next;
        self.next = self.next.checked_add(1).unwrap();
        let response = self.exchange(&json!({
            "jsonrpc": "2.0", "id": id, "method": method,
            "_meta": { "deadline_unix_ms": deadline() }, "params": params,
        }));
        assert_eq!(response["id"], json!(id));
        response
    }

    /// `rpc.initialize` for `uri`, with the manifest in `base_dir` and `reason`.
    fn initialize(&mut self, uri: &str, base_dir: Option<&Path>, reason: Option<&str>) -> Value {
        self.call(
            "rpc.initialize",
            &json!({
                "protocol": "secretspec.provider",
                "versions": [1],
                "client": { "name": "test", "version": "1" },
                "limits": { "max_frame_bytes": 65_536, "max_in_flight": 4 },
                "client_methods": ["client.credential"],
                "application": { "scheme": "safix", "uri": uri, "context": {
                    "project": "demo",
                    "profile": "default",
                    "base_dir": base_dir.map(|path| path.display().to_string()),
                    "reason": reason,
                    "requested_authorization_duration_ms": null,
                }},
            }),
        )
    }

    /// Close standard input and wait; what the endpoint wrote to standard
    /// error.
    fn finish(mut self) -> (String, Vec<u8>) {
        drop(self.input.take());
        let output = self.child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "the endpoint exited {:?}",
            output.status
        );
        (self.wire, output.stderr)
    }
}

fn ready(fixture: &Fixture, extra: &[(&str, &str)]) -> Session {
    let mut session = Session::start(fixture, extra);
    let initialized = session.initialize("safix://alice", Some(&fixture.repo), Some("testing"));
    assert!(initialized.get("result").is_some(), "{initialized}");
    session
}

fn convention(key: &str) -> Value {
    json!({ "address": { "kind": "convention", "project": "demo", "profile": "default", "key": key } })
}

fn native(item: &str) -> Value {
    json!({ "address": { "kind": "native", "coordinates": { "item": item } } })
}

fn kind(response: &Value) -> &str {
    response["error"]["data"]["kind"].as_str().unwrap_or("none")
}

/// `fixture`'s access log, as records.
fn records(fixture: &Fixture) -> Vec<Value> {
    let path = state_home(fixture).join("safix").join("access.jsonl");
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn a_terminal_is_refused() {
    let fixture = Fixture::new();
    let refused = fixture.run_on_terminal(&["provider"], "", &[NO_NIX]);
    assert!(!refused.succeeded());
    assert!(
        refused.stderr.contains("standard input is a terminal"),
        "{}",
        refused.stderr
    );
}

#[test]
fn an_unknown_provider_subcommand_names_the_three() {
    let fixture = Fixture::new();
    let refused = run(&fixture, &["provider", "frobnicate"], None);
    assert!(!refused.succeeded());
    for word in ["register", "allow", "revoke"] {
        assert!(
            refused.stderr.contains(word),
            "{word} is not named:\n{}",
            refused.stderr
        );
    }
}

#[test]
fn reads_answer_by_convention_and_by_reference() {
    let fixture = declared();
    allow(&fixture);
    let mut session = ready(&fixture, &[]);

    let found = session.call("provider.get", &convention("API_TOKEN"));
    assert_eq!(
        found["result"],
        json!({ "status": "found", "value": "CANARY-token-1", "expires_at_unix_ms": null })
    );
    let multi = session.call("provider.get", &native("db_password"));
    assert_eq!(
        multi["result"]["value"],
        json!("CANARY-password-2\nsecond line")
    );
    let unset = session.call("provider.get", &convention("UNSET_KEY"));
    assert_eq!(unset["result"], json!({ "status": "missing" }));
    let undeclared = session.call("provider.get", &convention("NOBODY_DECLARED"));
    assert_eq!(undeclared["result"], json!({ "status": "missing" }));
    let resolved = session.call("provider.resolve_address", &convention("API_TOKEN"));
    assert_eq!(
        resolved["result"],
        json!({ "coordinates": { "item": "api_token" } })
    );

    let other_profile = session.call(
        "provider.get",
        &json!({ "address": { "kind": "convention", "project": "demo", "profile": "nowhere", "key": "API_TOKEN" } }),
    );
    assert_eq!(kind(&other_profile), "invalid_params");
    let other_project = session.call(
        "provider.get",
        &json!({ "address": { "kind": "convention", "project": "elsewhere", "profile": "default", "key": "API_TOKEN" } }),
    );
    assert_eq!(kind(&other_project), "invalid_params");
    let field = session.call(
        "provider.get",
        &json!({ "address": { "kind": "native", "coordinates": { "item": "api_token", "field": "x" } } }),
    );
    assert_eq!(kind(&field), "invalid_params");

    let reflected = session.call(
        "provider.reflect",
        &json!({ "project": "demo", "profile": "default" }),
    );
    let declarations = &reflected["result"]["declarations"];
    assert_eq!(
        declarations["API_TOKEN"],
        json!({ "description": "the API token", "required": false, "ref": { "item": "api_token" } })
    );
    assert_eq!(
        declarations["DB_PASSWORD"],
        json!({ "description": "", "required": true, "ref": { "item": "db_password" } })
    );
    assert!(declarations.get("BOB_ONLY").is_none());
    assert!(!reflected.to_string().contains("CANARY-default"));

    let (_, stderr) = session.finish();
    assert!(stderr.is_empty(), "the endpoint wrote to standard error");
}

#[test]
fn an_entry_the_holder_does_not_hold_is_permission_denied() {
    let fixture = declared();
    allow(&fixture);
    let mut session = ready(&fixture, &[]);
    let refused = session.call("provider.get", &convention("BOB_ONLY"));
    assert_eq!(kind(&refused), "permission_denied");
    let by_reference = session.call("provider.get", &native("bob_only"));
    assert_eq!(kind(&by_reference), "permission_denied");
    session.finish();
}

#[test]
fn a_repository_not_on_the_list_is_refused() {
    let fixture = declared();
    let mut session = ready(&fixture, &[]);
    let refused = session.call("provider.get", &convention("API_TOKEN"));
    assert_eq!(kind(&refused), "permission_denied");
    assert_eq!(
        refused["error"]["message"],
        json!("safix::provider_root_not_allowed")
    );
    session.finish();
}

#[test]
fn an_unsafe_list_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = declared();
    allow(&fixture);
    let list = config_home(&fixture).join("safix").join("provider-roots");
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o666)).unwrap();
    let mut session = ready(&fixture, &[]);
    let refused = session.call("provider.get", &convention("API_TOKEN"));
    assert_eq!(kind(&refused), "permission_denied");
    assert_eq!(
        refused["error"]["message"],
        json!("safix::provider_roots_unsafe")
    );
    session.finish();
}

#[test]
fn a_session_without_a_manifest_directory_reads_nothing() {
    let fixture = declared();
    allow(&fixture);
    let mut session = Session::start(&fixture, &[]);
    assert!(
        session
            .initialize("safix://alice", None, None)
            .get("result")
            .is_some()
    );
    let refused = session.call("provider.get", &convention("API_TOKEN"));
    assert_eq!(kind(&refused), "invalid_params");
    session.finish();
}

#[test]
fn a_uri_with_a_query_is_refused_at_initialization() {
    let fixture = Fixture::new();
    let mut session = Session::start(&fixture, &[]);
    let refused = session.initialize("safix://alice?token=1", Some(&fixture.repo), None);
    assert_eq!(kind(&refused), "invalid_params");
    session.finish();
}

#[test]
fn writes_are_refused_and_change_nothing() {
    let fixture = declared();
    allow(&fixture);
    let before = fixture.git(&["status", "--porcelain", "--ignored"]);
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let mut session = ready(&fixture, &[]);
    for (method, params) in [
        (
            "provider.set",
            json!({ "address": convention("API_TOKEN")["address"], "value": "CANARY-write" }),
        ),
        ("provider.delete", convention("API_TOKEN")),
        ("provider.check_writable", convention("API_TOKEN")),
        ("provider.clear", json!({})),
    ] {
        let refused = session.call(method, &params);
        assert_eq!(kind(&refused), "capability_required", "{method}");
    }
    session.finish();
    assert_eq!(fixture.git(&["status", "--porcelain", "--ignored"]), before);
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(
        run(&fixture, &["get", "alice", "api_token"], None)
            .expect_success("get")
            .stdout,
        b"CANARY-token-1"
    );
}

/// The sops spy's record of every invocation, one argument per line.
fn spied(spool: &Path) -> String {
    std::fs::read_to_string(spool.join("argv")).unwrap_or_default()
}

fn spy_environment(spool: &Path) -> Vec<(String, String)> {
    vec![
        ("SAFIX_SOPS".to_owned(), shim().to_owned()),
        ("SAFIX_SHIM_ROLE".to_owned(), "spy".to_owned()),
        ("SAFIX_SHIM_SOPS".to_owned(), real_sops()),
        ("SAFIX_SHIM_SPY".to_owned(), spool.display().to_string()),
    ]
}

#[test]
fn presence_decrypts_nothing() {
    let fixture = declared();
    allow(&fixture);
    let spool = fixture.work.join("spy-exists");
    let environment = spy_environment(&spool);
    let extra: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut session = ready(&fixture, &extra);
    assert_eq!(
        session.call("provider.exists", &convention("API_TOKEN"))["result"],
        json!({ "exists": true })
    );
    assert_eq!(
        session.call("provider.exists", &convention("UNSET_KEY"))["result"],
        json!({ "exists": false })
    );
    session.finish();
    assert!(
        !spied(&spool).lines().any(|line| line == "decrypt"),
        "{}",
        spied(&spool)
    );
}

#[test]
fn a_batch_decrypts_each_document_once() {
    let fixture = declared();
    allow(&fixture);
    let spool = fixture.work.join("spy-batch");
    let environment = spy_environment(&spool);
    let extra: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut session = ready(&fixture, &extra);
    let batch = session.call(
        "provider.get_many",
        &json!({ "requests": [
            { "name": "A", "address": convention("API_TOKEN")["address"] },
            { "name": "B", "address": convention("DB_PASSWORD")["address"] },
            { "name": "C", "address": convention("NOBODY_DECLARED")["address"] },
        ]}),
    );
    assert_eq!(
        batch["result"],
        json!({ "results": [
            { "name": "A", "status": "found", "value": "CANARY-token-1", "expires_at_unix_ms": null },
            { "name": "B", "status": "found", "value": "CANARY-password-2\nsecond line", "expires_at_unix_ms": null },
            { "name": "C", "status": "missing" },
        ]})
    );
    session.finish();
    let argv = spied(&spool);
    let mut documents: Vec<&str> = argv
        .split(shim())
        .filter(|invocation| invocation.lines().any(|line| line == "decrypt"))
        .filter_map(|invocation| {
            invocation.lines().rfind(|line| {
                Path::new(line)
                    .extension()
                    .is_some_and(|extension| extension == "yaml" || extension == "json")
            })
        })
        .collect();
    assert!(!documents.is_empty(), "nothing was decrypted:\n{argv}");
    let count = documents.len();
    documents.sort_unstable();
    documents.dedup();
    assert_eq!(
        documents.len(),
        count,
        "a document was decrypted twice:\n{argv}"
    );
}

#[test]
fn every_read_is_recorded_with_the_protocol_reason() {
    let fixture = declared();
    allow(&fixture);
    let mut session = ready(&fixture, &[]);
    session.call("provider.get", &convention("API_TOKEN"));
    session.call(
        "provider.get_many",
        &json!({ "requests": [
            { "name": "A", "address": convention("API_TOKEN")["address"] },
            { "name": "B", "address": convention("DB_PASSWORD")["address"] },
        ]}),
    );
    session.finish();
    let logged = records(&fixture);
    let provider: Vec<&Value> = logged
        .iter()
        .filter(|record| record["verb"] == "provider")
        .collect();
    assert_eq!(provider.len(), 3, "{logged:?}");
    for record in &provider {
        assert_eq!(record["reason"], json!("testing"));
        assert_eq!(record["reason_source"], json!("protocol"));
    }
    let text = serde_json::to_string(&logged).unwrap();
    assert!(!text.contains("CANARY"), "a value reached the log");
}

/// A batch whose records cannot be written releases no value: the records
/// are appended and flushed before any document is decrypted, and the
/// response is built only after that.
#[test]
fn a_batch_whose_records_cannot_be_written_sends_no_value() {
    let fixture = declared();
    allow(&fixture);
    let log_directory = state_home(&fixture).join("safix");
    std::fs::create_dir_all(&log_directory).unwrap();
    let elsewhere = fixture.work.join("elsewhere.jsonl");
    std::fs::write(&elsewhere, "").unwrap();
    let log = log_directory.join("access.jsonl");
    let _ = std::fs::remove_file(&log);
    std::os::unix::fs::symlink(&elsewhere, &log).unwrap();
    let mut session = ready(&fixture, &[]);
    let batch = session.call(
        "provider.get_many",
        &json!({ "requests": [
            { "name": "A", "address": convention("API_TOKEN")["address"] },
            { "name": "B", "address": convention("DB_PASSWORD")["address"] },
        ]}),
    );
    assert_eq!(kind(&batch), "unavailable", "{batch}");
    let (wire, _) = session.finish();
    assert!(
        !wire.contains("CANARY"),
        "a value left without its record:\n{wire}"
    );
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "");
}

#[test]
fn presence_is_not_recorded() {
    let fixture = declared();
    allow(&fixture);
    let mut session = ready(&fixture, &[]);
    session.call("provider.exists", &convention("API_TOKEN"));
    session.call(
        "provider.reflect",
        &json!({ "project": "demo", "profile": "default" }),
    );
    session.call("provider.resolve_address", &convention("API_TOKEN"));
    session.finish();
    assert!(
        !records(&fixture)
            .iter()
            .any(|record| record["verb"] == "provider"),
        "a read that decrypts nothing was recorded"
    );
}

#[test]
fn a_missing_reason_is_refused_when_required() {
    let fixture = declared();
    allow(&fixture);
    let mut session = Session::start(&fixture, &[("CLAUDECODE", "1")]);
    assert!(
        session
            .initialize("safix://alice", Some(&fixture.repo), None)
            .get("result")
            .is_some()
    );
    let refused = session.call("provider.get", &convention("API_TOKEN"));
    assert_eq!(kind(&refused), "permission_denied");
    assert_eq!(refused["error"]["message"], json!("safix::reason_required"));
    session.finish();
    assert!(
        records(&fixture)
            .iter()
            .any(|record| record["verb"] == "provider" && record["outcome"] == "refused"),
        "{:?}",
        records(&fixture)
    );
}

#[test]
fn no_canary_reaches_the_wire_or_stderr() {
    let fixture = declared();
    let mut refused = ready(&fixture, &[]);
    refused.call("provider.get", &convention("API_TOKEN"));
    let (refused_wire, refused_stderr) = refused.finish();
    allow(&fixture);
    let mut session = ready(&fixture, &[]);
    session.call("provider.get", &convention("BOB_ONLY"));
    session.call("provider.get", &native("CANARY_ENTRY"));
    session.call(
        "provider.get",
        &json!({ "address": { "kind": "convention", "project": "CANARY_PROJECT", "profile": "default", "key": "X" } }),
    );
    let (wire, stderr) = session.finish();
    let wire = format!("{refused_wire}{wire}");
    assert_eq!(refused_stderr, Vec::<u8>::new());
    let repository = fixture.repo.display().to_string();
    let canonical = std::fs::canonicalize(&fixture.repo)
        .unwrap()
        .display()
        .to_string();
    for leaked in [
        "bob_only",
        "BOB_ONLY",
        "CANARY",
        repository.as_str(),
        canonical.as_str(),
    ] {
        let errors: String = wire
            .lines()
            .filter(|line| line.contains("\"error\""))
            .collect();
        assert!(
            !errors.contains(leaked),
            "{leaked} reached an error:\n{errors}"
        );
    }
    assert_eq!(stderr, Vec::<u8>::new());
}

#[test]
fn registering_twice_changes_nothing() {
    let fixture = Fixture::new();
    let first = run(&fixture, &["provider", "register"], None).expect_success("register");
    assert!(first.stderr.contains("registered"));
    let claim = claim_directory(&fixture).join("safix.secretspec.json");
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&claim).unwrap()).unwrap();
    assert!(Path::new(written["executable"].as_str().unwrap()).is_absolute());
    let metadata = std::fs::symlink_metadata(&claim).unwrap();
    assert!(metadata.file_type().is_file());
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
    }
    let again = run(&fixture, &["provider", "register"], None).expect_success("register again");
    assert!(again.stderr.contains("already registered"));
}

#[test]
fn a_claim_for_another_executable_is_kept() {
    let fixture = Fixture::new();
    let directory = claim_directory(&fixture);
    std::fs::create_dir_all(&directory).unwrap();
    let claim = directory.join("safix.secretspec.json");
    let other = "{\"executable\":\"/opt/other/safix\",\"environment\":[]}\n";
    std::fs::write(&claim, other).unwrap();
    let config = config_home(&fixture);
    let refused = fixture.run_graphical_env(
        &["provider", "register"],
        &[NO_NIX, ("XDG_CONFIG_HOME", config.to_str().unwrap())],
    );
    assert!(!refused.succeeded());
    assert_eq!(refused.refusal_code(), "provider_claim_conflict");
    assert_eq!(std::fs::read_to_string(&claim).unwrap(), other);
}
