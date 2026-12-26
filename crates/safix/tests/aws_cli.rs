//! The AWS backends, driven by the real `aws` against `moto_server`.
//!
//! moto is a free local emulator of the AWS APIs, in nixpkgs, and the real AWS
//! CLI talks to it through `--endpoint-url`, which the declared `endpoint`
//! becomes. So `checks.safix-aws-cli` runs this file with the real `aws` and
//! `moto_server` on the path. What it shows is how the CLI carries safix's
//! vectors and how safix reads the CLI's answers; how AWS itself enforces
//! permissions, versions and encryption is moto's model of it, and the docs
//! state that the services themselves are unobserved.
//!
//! The server is started here, on a loopback port this process picked, and
//! killed when its guard drops. Each test runs itself again with the emulator's
//! fixture credentials and nothing of the operator's; the signed-out case names
//! a profile, from a configuration file of the test's own, that has none.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, Command, Stdio};

use safix_core::endpoint::{Endpoint as _, Existing, Record, ResolvedFields};
use safix_core::secret_store::{Location, Store};
use safix_core::target_report::StoreTarget;
use safix_core::{Error, Secret};

/// Whether `aws` and `moto_server` both run here; a run that requires them
/// fails without them rather than passing having asserted nothing.
fn installed() -> bool {
    // `moto_server` has no `--version`; its `--help` exits zero.
    let present = [("aws", "--version"), ("moto_server", "--help")]
        .into_iter()
        .all(|(program, probe)| {
            harness::confined(program)
                .arg(probe)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        });
    assert!(
        present || std::env::var_os("SAFIX_TEST_REQUIRE_AWS").is_none(),
        "this run requires aws and moto_server on the path"
    );
    if !present {
        eprintln!("aws_cli: aws or moto_server is absent; nothing was asserted");
    }
    present
}

/// Whether one test has both programs and runs with the emulator's fixture
/// credentials and nothing of the operator's: the runtime under test starts
/// `aws` from this process's own environment.
fn ready(test: &str) -> bool {
    if !installed() {
        return false;
    }
    let config = harness::scratch_file(
        &format!("aws-config-{test}"),
        "[profile nocreds]\nregion = us-east-1\n",
    );
    let ready = harness::confined_here(
        test,
        &[
            ("AWS_ACCESS_KEY_ID", "testing"),
            ("AWS_SECRET_ACCESS_KEY", "testing"),
            ("AWS_DEFAULT_REGION", "us-east-1"),
            ("AWS_CONFIG_FILE", config.to_str().unwrap()),
            ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
        ],
    );
    if !ready {
        std::fs::remove_file(config).unwrap();
    }
    ready
}

/// One emulator, killed when dropped.
struct Server {
    child: Child,
    endpoint: String,
}

impl Server {
    fn start() -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Command::new("moto_server")
            .args(["-H", "127.0.0.1", "-p", &port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The emulator logs this line once it is listening; reading up to it is
        // the readiness signal, with no clock involved.
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        loop {
            let line = lines
                .next()
                .expect("the emulator exited before it listened")
                .unwrap();
            if line.contains("Running on http://127.0.0.1") {
                break;
            }
        }
        std::thread::spawn(move || for _ in lines {});
        let server = Self {
            child,
            endpoint: format!("http://127.0.0.1:{port}"),
        };
        // The emulator loads each service it models on the first request for
        // it, which on a loaded machine outlasts the client's read timeout. A
        // request to each here, the writes in a region no test reads, ends
        // once that is done, so no run of safix's meets it.
        server.aws(&["sts", "get-caller-identity"], None);
        for write in [
            ["secretsmanager", "create-secret", "--secret-string"].as_slice(),
            &["ssm", "put-parameter", "--type", "SecureString", "--value"],
        ] {
            let mut arguments = write.to_vec();
            arguments.extend(["x", "--name", "warm", "--region", "eu-west-1"]);
            server.aws(&arguments, None);
        }
        server
    }

    fn location(&self, prefix: &str) -> Location {
        Location {
            endpoint: Some(self.endpoint.clone()),
            prefix: Some(prefix.to_owned()),
            ..Location::default()
        }
    }

    /// The real client, as another writer than safix. It waits for its answer
    /// however long that takes and asks once, so a slow emulator never makes
    /// it repeat a write that landed.
    fn aws(&self, arguments: &[&str], input: Option<&str>) -> serde_json::Value {
        let mut child = Command::new("aws")
            .arg("--endpoint-url")
            .arg(&self.endpoint)
            .args(["--output", "json", "--cli-read-timeout", "0"])
            .args(arguments)
            .env("AWS_PAGER", "")
            .env("AWS_MAX_ATTEMPTS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            if let Some(input) = input {
                stdin.write_all(input.as_bytes()).unwrap();
            }
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "aws {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if output.stdout.iter().all(u8::is_ascii_whitespace) {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&output.stdout).unwrap()
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn value(text: &str) -> Secret {
    Secret::read_from(&mut text.as_bytes()).unwrap()
}

fn record(text: &str) -> Record {
    Record {
        value: Some(value(text)),
        fields: ResolvedFields::default(),
    }
}

fn held(store: &Store, address: &str) -> Option<Secret> {
    store
        .read(address, &ResolvedFields::default())
        .unwrap()
        .and_then(|reading| reading.record.value)
}

#[test]
fn a_profile_without_credentials_is_refused_naming_the_login() {
    if !ready("a_profile_without_credentials_is_refused_naming_the_login") {
        return;
    }
    let server = Server::start();
    let location = Location {
        profile: Some(String::from("nocreds")),
        ..server.location("app/")
    };
    let Err(refusal) = Store::open(StoreTarget::AwsSecretsManager, &location) else {
        panic!("a store opened with a profile that has no credentials");
    };
    let Error::SecretStoreSignedOut { remedy, .. } = refusal else {
        panic!("not refused as signed out: {refusal}");
    };
    assert_eq!(remedy, "aws login --profile nocreds");
}

#[test]
fn secrets_manager_creates_changes_and_keeps_every_version() {
    if !ready("secrets_manager_creates_changes_and_keeps_every_version") {
        return;
    }
    let server = Server::start();
    let mut store = Store::open(StoreTarget::AwsSecretsManager, &server.location("app/")).unwrap();

    assert!(held(&store, "app/db").is_none());
    store
        .write("app/db", &record("s3cr\nt\n"), Existing::Absent, None)
        .unwrap();
    assert!(held(&store, "app/db").unwrap().equals(&value("s3cr\nt\n")));
    store
        .write("app/db", &record("rotated"), Existing::Present, None)
        .unwrap();
    assert!(held(&store, "app/db").unwrap().equals(&value("rotated")));

    // The superseded version is still there under its label: nothing deleted.
    let previous = server.aws(
        &[
            "secretsmanager",
            "get-secret-value",
            "--secret-id",
            "app/db",
            "--version-stage",
            "AWSPREVIOUS",
        ],
        None,
    );
    assert_eq!(previous["SecretString"], "s3cr\nt\n");
}

#[test]
fn a_secret_changed_after_the_read_is_refused_and_kept() {
    if !ready("a_secret_changed_after_the_read_is_refused_and_kept") {
        return;
    }
    let server = Server::start();
    server.aws(
        &[
            "secretsmanager",
            "create-secret",
            "--name",
            "app/api",
            "--secret-string",
            "first",
        ],
        None,
    );
    let mut store = Store::open(StoreTarget::AwsSecretsManager, &server.location("app/")).unwrap();
    assert!(held(&store, "app/api").unwrap().equals(&value("first")));
    server.aws(
        &[
            "secretsmanager",
            "put-secret-value",
            "--secret-id",
            "app/api",
            "--secret-string",
            "theirs",
        ],
        None,
    );
    let refusal = store
        .write("app/api", &record("ours"), Existing::Present, None)
        .unwrap_err();
    assert!(
        matches!(refusal, Error::SecretStoreMoved { .. }),
        "{refusal}"
    );
    let kept = server.aws(
        &[
            "secretsmanager",
            "get-secret-value",
            "--secret-id",
            "app/api",
        ],
        None,
    );
    assert_eq!(kept["SecretString"], "theirs");
}

#[test]
fn a_create_onto_a_name_another_writer_took_is_refused() {
    if !ready("a_create_onto_a_name_another_writer_took_is_refused") {
        return;
    }
    let server = Server::start();
    let mut store = Store::open(StoreTarget::AwsParameterStore, &server.location("/app")).unwrap();
    assert!(held(&store, "/app/token").is_none());
    server.aws(
        &[
            "ssm",
            "put-parameter",
            "--name",
            "/app/token",
            "--type",
            "SecureString",
            "--value",
            "theirs",
        ],
        None,
    );
    let refusal = store
        .write("/app/token", &record("ours"), Existing::Absent, None)
        .unwrap_err();
    assert!(
        matches!(refusal, Error::SecretStoreMoved { .. }),
        "{refusal}"
    );
    let kept = server.aws(
        &[
            "ssm",
            "get-parameter",
            "--name",
            "/app/token",
            "--with-decryption",
        ],
        None,
    );
    assert_eq!(kept["Parameter"]["Value"], "theirs");
}

#[test]
fn parameter_store_keeps_the_type_and_the_history() {
    if !ready("parameter_store_keeps_the_type_and_the_history") {
        return;
    }
    let server = Server::start();
    let mut store = Store::open(StoreTarget::AwsParameterStore, &server.location("/app")).unwrap();
    store
        .write("/app/db", &record("first\n"), Existing::Absent, None)
        .unwrap();
    store
        .write("/app/db", &record("second"), Existing::Present, None)
        .unwrap();
    assert!(held(&store, "/app/db").unwrap().equals(&value("second")));
    let current = server.aws(&["ssm", "get-parameter", "--name", "/app/db"], None);
    assert_eq!(current["Parameter"]["Type"], "SecureString");
    assert_eq!(current["Parameter"]["Version"], 2);
    let history = server.aws(
        &[
            "ssm",
            "get-parameter-history",
            "--name",
            "/app/db",
            "--with-decryption",
        ],
        None,
    );
    assert_eq!(history["Parameters"][0]["Value"], "first\n");
}

#[test]
fn the_memory_lands_in_the_companion_and_the_listing_claims_both() {
    if !ready("the_memory_lands_in_the_companion_and_the_listing_claims_both") {
        return;
    }
    let server = Server::start();
    server.aws(
        &[
            "ssm",
            "put-parameter",
            "--name",
            "/app/stray",
            "--type",
            "SecureString",
            "--value",
            "x",
        ],
        None,
    );
    let mut store = Store::open(StoreTarget::AwsParameterStore, &server.location("/app")).unwrap();
    store.read("/app/db", &ResolvedFields::default()).unwrap();
    let memory = value("safix-sync-v1 0000");
    store
        .write(
            "/app/db",
            &record("agreed"),
            Existing::Absent,
            Some(&memory),
        )
        .unwrap();
    assert!(store.recall("/app/db").unwrap().equals(&memory));
    let mut listed = store.list().unwrap();
    listed.sort();
    assert_eq!(
        listed,
        ["/app/db", "/app/db.safix-sync-state", "/app/stray"]
    );
    let claimed = store.claims("/app/db");
    assert!(claimed.contains(&String::from("/app/db.safix-sync-state")));
    assert!(!claimed.contains(&String::from("/app/stray")));
}

/// The CLI reads a `file://` parameter in text mode and turns a carriage
/// return into a newline, so safix refuses such a value before sending it.
#[test]
fn a_carriage_return_is_refused_because_the_cli_would_change_it() {
    if !ready("a_carriage_return_is_refused_because_the_cli_would_change_it") {
        return;
    }
    let server = Server::start();
    // What the CLI does with it, sent by the test rather than by safix.
    server.aws(
        &[
            "secretsmanager",
            "create-secret",
            "--name",
            "app/crlf",
            "--secret-string",
            "file:///dev/stdin",
        ],
        Some("line\r\nnext"),
    );
    let stored = server.aws(
        &[
            "secretsmanager",
            "get-secret-value",
            "--secret-id",
            "app/crlf",
        ],
        None,
    );
    assert_eq!(stored["SecretString"], "line\nnext");

    let mut store = Store::open(StoreTarget::AwsSecretsManager, &server.location("app/")).unwrap();
    assert!(held(&store, "app/refused").is_none());
    let refusal = store
        .write(
            "app/refused",
            &record("line\r\nnext"),
            Existing::Absent,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(refusal, Error::SecretStoreValueAltered { .. }),
        "{refusal}"
    );
    assert!(held(&store, "app/refused").is_none());
}
