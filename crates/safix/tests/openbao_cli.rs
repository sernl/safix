//! The `OpenBao` backend, driven against a real `bao server -dev`.
//!
//! `tests/support/bao-stub.rs` answers what safix sends because it was written
//! to; this file is where those answers are held to the real client and server.
//! `OpenBao` is free software in nixpkgs and its dev server needs no network
//! beyond loopback and no account, so `checks.safix-openbao-cli` runs this
//! file with `bao` on the path.
//!
//! # What makes it safe to run
//!
//! Every server is started here, on a loopback port this process picked, with
//! a `HOME` inside a directory this process made: a dev server writes its root
//! token to the token helper's file in `HOME`, and the operator's own
//! `~/.vault-token` must never be touched. Every server is killed when its
//! guard drops, on a failure too. The runtime under test is pointed at the
//! server through the declared `address`, and the token it presents is the
//! `BAO_TOKEN` each test runs itself again with, beside nothing of the
//! operator's.
//!
//! # What it covers
//!
//! - a client with no token the server accepts is refused as signed out,
//!   naming `bao login`;
//! - a sealed server is refused as sealed, naming `bao operator unseal`;
//! - an absent path reads as absent, and a create stores the bytes given, a
//!   carriage return and a trailing newline included;
//! - a change merges into the secret's other keys rather than replacing them;
//! - a secret changed after the run's read is refused as moved and keeps the
//!   other writer's value;
//! - a secret whose newest version was deleted reads as present without a
//!   value, and a write gives it a new version;
//! - a KV version 1 mount is refused;
//! - a write remembers the agreement in the companion secret, and the listing
//!   names both, each claimed;
//! - every superseded version is still there afterwards: nothing was deleted
//!   or destroyed.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use safix_core::endpoint::{Endpoint as _, Existing, Record, ResolvedFields};
use safix_core::secret_store::{Location, Store};
use safix_core::target_report::StoreTarget;
use safix_core::{Error, Secret};

/// Whether `bao` runs here; a run that requires the real tool fails without
/// it rather than passing having asserted nothing.
fn installed() -> bool {
    let present = harness::confined("bao")
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    assert!(
        present || std::env::var_os("SAFIX_TEST_REQUIRE_OPENBAO").is_none(),
        "this run requires bao on the path"
    );
    if !present {
        eprintln!("openbao_cli: bao is absent here; nothing was asserted");
    }
    present
}

/// Whether one test has `bao` and runs with nothing of the operator's: the
/// runtime under test starts `bao` from this process's own environment.
fn ready(test: &str) -> bool {
    installed() && harness::confined_here(test, &[("BAO_TOKEN", TOKEN)])
}

/// One dev server, killed when dropped.
struct Server {
    child: Child,
    address: String,
    home: PathBuf,
    token: String,
}

impl Server {
    fn start(label: &str, token: &str) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let home =
            std::env::temp_dir().join(format!("safix-openbao-cli-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let mut child = Command::new("bao")
            .args([
                "server",
                "-dev",
                &format!("-dev-root-token-id={token}"),
                &format!("-dev-listen-address=127.0.0.1:{port}"),
            ])
            .env("HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // The dev server prints this banner once it is unsealed and serving;
        // reading up to it is the readiness signal, with no clock involved.
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        loop {
            let line = lines
                .next()
                .expect("the dev server exited before it was ready")
                .unwrap();
            if line.contains("Development mode should NOT be used") {
                break;
            }
        }
        std::thread::spawn(move || for _ in lines {});
        Self {
            child,
            address: format!("http://127.0.0.1:{port}"),
            home,
            token: token.to_owned(),
        }
    }

    fn location(&self) -> Location {
        Location {
            address: Some(self.address.clone()),
            mount: Some(String::from("secret")),
            prefix: Some(String::from("apps/")),
            ..Location::default()
        }
    }

    /// The real client, as another writer than safix.
    fn bao(&self, arguments: &[&str], input: Option<&str>) -> String {
        let mut child = Command::new("bao")
            .args(arguments)
            .env("BAO_ADDR", &self.address)
            .env("BAO_TOKEN", &self.token)
            .env("HOME", &self.home)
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
            "bao {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// The root token the servers start with and safix presents.
const TOKEN: &str = "safix-check-root";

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
fn a_token_the_server_does_not_accept_is_refused_naming_the_login() {
    if !ready("a_token_the_server_does_not_accept_is_refused_naming_the_login") {
        return;
    }
    let server = Server::start("signed-out", "a-token-nobody-else-holds");
    let Err(refusal) = Store::open(StoreTarget::OpenBao, &server.location()) else {
        panic!("a store opened with a token its server does not accept");
    };
    let Error::SecretStoreSignedOut { remedy, .. } = refusal else {
        panic!("not refused as signed out: {refusal}");
    };
    assert_eq!(remedy, format!("bao login -address={}", server.address));
}

#[test]
fn a_create_stores_the_bytes_and_a_change_keeps_the_other_keys() {
    if !ready("a_create_stores_the_bytes_and_a_change_keeps_the_other_keys") {
        return;
    }
    let server = Server::start("round-trip", TOKEN);
    let mut store = Store::open(StoreTarget::OpenBao, &server.location()).unwrap();

    assert!(
        store
            .read("apps/db#password", &ResolvedFields::default())
            .unwrap()
            .is_none()
    );
    store
        .write(
            "apps/db#password",
            &record("s3cr\r\nt\n"),
            Existing::Absent,
            None,
        )
        .unwrap();
    assert!(
        held(&store, "apps/db#password")
            .unwrap()
            .equals(&value("s3cr\r\nt\n"))
    );

    // Another writer adds a key; safix's next change must not remove it.
    let other = server.bao(
        &["kv", "patch", "-mount=secret", "apps/db", "user=-"],
        Some("alice"),
    );
    assert!(other.contains("version"));
    assert!(held(&store, "apps/db#password").is_some());
    store
        .write(
            "apps/db#password",
            &record("rotated"),
            Existing::Present,
            None,
        )
        .unwrap();
    let after = server.bao(
        &["kv", "get", "-format=json", "-mount=secret", "apps/db"],
        None,
    );
    let after: serde_json::Value = serde_json::from_str(&after).unwrap();
    assert_eq!(after["data"]["data"]["user"], "alice");
    assert_eq!(after["data"]["data"]["password"], "rotated");
    // Nothing was destroyed: every version the writes superseded is still
    // there to read.
    assert_eq!(after["data"]["metadata"]["version"], 3);
    let first = server.bao(
        &[
            "kv",
            "get",
            "-format=json",
            "-version=1",
            "-mount=secret",
            "apps/db",
        ],
        None,
    );
    assert!(first.contains("s3cr\\r\\nt\\n"));
}

#[test]
fn a_change_another_writer_made_after_the_read_is_refused_and_kept() {
    if !ready("a_change_another_writer_made_after_the_read_is_refused_and_kept") {
        return;
    }
    let server = Server::start("moved", TOKEN);
    server.bao(
        &["kv", "put", "-mount=secret", "apps/api", "value=-"],
        Some("first"),
    );
    let mut store = Store::open(StoreTarget::OpenBao, &server.location()).unwrap();
    assert!(
        held(&store, "apps/api#value")
            .unwrap()
            .equals(&value("first"))
    );

    server.bao(
        &["kv", "put", "-mount=secret", "apps/api", "value=-"],
        Some("theirs"),
    );
    let refusal = store
        .write("apps/api#value", &record("ours"), Existing::Present, None)
        .unwrap_err();
    assert!(
        matches!(refusal, Error::SecretStoreMoved { .. }),
        "{refusal}"
    );
    let kept = server.bao(
        &["kv", "get", "-field=value", "-mount=secret", "apps/api"],
        None,
    );
    assert_eq!(kept, "theirs");
}

#[test]
fn a_deleted_newest_version_is_present_without_a_value_and_takes_a_new_one() {
    if !ready("a_deleted_newest_version_is_present_without_a_value_and_takes_a_new_one") {
        return;
    }
    let server = Server::start("deleted", TOKEN);
    server.bao(
        &["kv", "put", "-mount=secret", "apps/old", "value=-"],
        Some("gone"),
    );
    server.bao(&["kv", "delete", "-mount=secret", "apps/old"], None);
    let mut store = Store::open(StoreTarget::OpenBao, &server.location()).unwrap();

    let reading = store
        .read("apps/old#value", &ResolvedFields::default())
        .unwrap()
        .expect("a deleted version still leaves a secret");
    assert!(reading.record.value.is_none());
    store
        .write("apps/old#value", &record("back"), Existing::Present, None)
        .unwrap();
    assert!(
        held(&store, "apps/old#value")
            .unwrap()
            .equals(&value("back"))
    );
}

#[test]
fn a_version_one_mount_is_refused() {
    if !ready("a_version_one_mount_is_refused") {
        return;
    }
    let server = Server::start("kv1", TOKEN);
    server.bao(
        &["secrets", "enable", "-path=legacy", "-version=1", "kv"],
        None,
    );
    server.bao(
        &["kv", "put", "-mount=legacy", "apps/one", "value=-"],
        Some("flat"),
    );
    let location = Location {
        mount: Some(String::from("legacy")),
        ..server.location()
    };
    let store = Store::open(StoreTarget::OpenBao, &location).unwrap();
    let Err(refusal) = store.read("apps/one#value", &ResolvedFields::default()) else {
        panic!("a KV version 1 answer was read");
    };
    assert!(
        matches!(refusal, Error::SecretStoreAnswerUnreadable { .. }),
        "{refusal}"
    );
    assert!(store.refuses(&refusal));
}

#[test]
fn the_memory_lands_in_the_companion_and_the_listing_claims_both() {
    if !ready("the_memory_lands_in_the_companion_and_the_listing_claims_both") {
        return;
    }
    let server = Server::start("memory", TOKEN);
    server.bao(
        &["kv", "put", "-mount=secret", "apps/stray", "value=-"],
        Some("nobody's"),
    );
    let mut store = Store::open(StoreTarget::OpenBao, &server.location()).unwrap();
    store
        .read("apps/db#value", &ResolvedFields::default())
        .unwrap();
    let memory = value("safix-sync-v1 0000");
    store
        .write(
            "apps/db#value",
            &record("agreed"),
            Existing::Absent,
            Some(&memory),
        )
        .unwrap();
    assert!(store.recall("apps/db#value").unwrap().equals(&memory));

    let mut listed = store.list().unwrap();
    listed.sort();
    assert_eq!(
        listed,
        ["apps/db", "apps/db.safix-sync-state", "apps/stray"]
    );
    let claimed = store.claims("apps/db#value");
    assert!(claimed.contains(&String::from("apps/db")));
    assert!(claimed.contains(&String::from("apps/db.safix-sync-state")));
    assert!(store.is_companion("apps/db.safix-sync-state"));
    assert!(!claimed.contains(&String::from("apps/stray")));
}

#[test]
fn a_sealed_server_is_refused_naming_the_unseal() {
    if !ready("a_sealed_server_is_refused_naming_the_unseal") {
        return;
    }
    let server = Server::start("sealed", TOKEN);
    server.bao(&["operator", "seal"], None);
    let Err(refusal) = Store::open(StoreTarget::OpenBao, &server.location()) else {
        panic!("a store opened on a sealed server");
    };
    let Error::SecretStoreSealed { remedy, .. } = refusal else {
        panic!("not refused as sealed: {refusal}");
    };
    assert_eq!(
        remedy,
        format!("bao operator unseal -address={}", server.address)
    );
}

#[path = "support/store_cases.rs"]
mod cases;

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    use serde_json::json;
    cases::modes("openbao", |mode| {
        let server = Server::start("matrix", TOKEN);
        let mut f = harness::Fixture::new();
        f.seed_output("token", harness::ALICE_FILE);
        f.store_settings_are("openbao", json!({"mount":"secret", "address":server.address}));
        f.seed_store_mapping("openbao", "item", mode, ("alice", "token"), &json!({"name":"apps/db", "key":"password"}), &json!({}));
        cases::Cases {
            fixture: &f,
            target: "openbao",
            env: &[("HOME".into(), server.home.display().to_string())],
            feed: "",
            other: &|text| { server.bao(&["kv", "put", "-mount=secret", "apps/db", "password=-"], Some(text)); },
        }.mode(mode);
    });
}
