//! `safix sync secret-service` driven through libsecret's real `secret-tool`
//! against a real gnome-keyring, on a session bus this test starts.
//!
//! `secret_service.rs` drives the stub `tests/support/secret-tool-stub.rs`,
//! which answers what safix sends because it was written to. This file is the
//! other half: the same claims against the real command, so a change in its
//! options, its reading of standard input, its matching of attributes or its
//! wording turns `checks.safix-secret-service-cli` red.
//!
//! # The keyring is created here and nowhere else
//!
//! [`Keyring`] starts a `dbus-daemon` listening on a socket inside the
//! fixture's scratch directory, with one service file that starts
//! `gnome-keyring-daemon --foreground --components=secrets --unlock` on first
//! use, its keyrings under the same directory and its password a fixture word
//! on its standard input. D-Bus activation is what makes the first call wait
//! for the keyring to own its name, so nothing here sleeps or retries. The
//! operator's own session bus is never named: `harness::refuse_a_real_keyring`
//! fails any run whose bus is outside the scratch directory.
//!
//! A keyring is locked through the Secret Service's own `Lock` method over
//! `dbus-send`, because `secret-tool` has no verb safix would ever run for it.
//!
//! Absent rather than trivially green where the programs are not installed:
//! `checks.safix-secret-service-cli` supplies libsecret, gnome-keyring and dbus.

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
use std::process::{Child, Output, Stdio};

use harness::{ALICE_FILE, Fixture};
use serde_json::json;

const NOTHING_TO_FEED: &str = "";

/// The keyring's own password, which only `gnome-keyring-daemon` ever reads.
const KEYRING_PASSWORD: &str = "fixture-keyring-password";

/// Whether every program this file drives is on the path.
fn installed() -> bool {
    [
        "secret-tool",
        "dbus-daemon",
        "dbus-send",
        "gnome-keyring-daemon",
    ]
    .into_iter()
    .all(|program| {
        harness::confined(program)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    })
}

fn present(what: &str) -> bool {
    if installed() {
        return true;
    }
    println!(
        "secret-tool, dbus or gnome-keyring is not installed; {what} asserts nothing on this machine"
    );
    false
}

/// A session bus in the fixture's scratch directory, with or without a keyring
/// D-Bus starts on demand.
struct Keyring {
    bus: Child,
    root: PathBuf,
}

impl Keyring {
    fn start(fixture: &Fixture, with_keyring: bool) -> Self {
        let root = fixture.work.join("keyring");
        let services = root.join("services");
        for directory in ["services", "data", "config", "runtime"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root.join("runtime"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let servicedir = if with_keyring {
            let password = root.join("password");
            std::fs::write(&password, KEYRING_PASSWORD).unwrap();
            let script = root.join("keyring.sh");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\n\
                     DBUS_SESSION_BUS_ADDRESS=unix:path={bus}\n\
                     export DBUS_SESSION_BUS_ADDRESS\n\
                     exec gnome-keyring-daemon --foreground --components=secrets --unlock \
                     < {password} 2> {log}\n",
                    bus = root.join("bus").display(),
                    password = password.display(),
                    log = root.join("keyring.log").display(),
                ),
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            std::fs::write(
                services.join("org.freedesktop.secrets.service"),
                format!(
                    "[D-BUS Service]\nName=org.freedesktop.secrets\nExec={}\n",
                    script.display()
                ),
            )
            .unwrap();
            format!("<servicedir>{}</servicedir>", services.display())
        } else {
            String::new()
        };
        let config = root.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
                 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
                 <busconfig><type>session</type><listen>unix:path={}</listen>\
                 <auth>EXTERNAL</auth>{servicedir}\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy>\
                 </busconfig>\n",
                root.join("bus").display()
            ),
        )
        .unwrap();
        let mut bus = harness::confined("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .env("HOME", &root)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // The address is printed once the socket listens.
        let mut address = String::new();
        BufReader::new(bus.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        assert!(
            address.starts_with("unix:path="),
            "dbus-daemon printed {address:?}"
        );
        Self { bus, root }
    }

    fn address(&self) -> String {
        format!("unix:path={}", self.root.join("bus").display())
    }

    fn env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_SECRET_TOOL".to_owned(), "secret-tool".to_owned()),
            ("DBUS_SESSION_BUS_ADDRESS".to_owned(), self.address()),
        ]
    }

    /// `secret-tool` itself, with a value only ever on standard input.
    fn tool(&self, arguments: &[&str], value: Option<&[u8]>) -> Output {
        let mut child = harness::confined("secret-tool")
            .args(arguments)
            .env("DBUS_SESSION_BUS_ADDRESS", self.address())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            if let Some(value) = value {
                stdin.write_all(value).unwrap();
            }
        }
        child.wait_with_output().unwrap()
    }

    fn store(&self, label: &str, attributes: &[&str], value: &[u8]) {
        let mut arguments = vec!["store".to_owned(), format!("--label={label}")];
        arguments.extend(attributes.iter().map(|word| (*word).to_owned()));
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let stored = self.tool(&words, Some(value));
        assert!(
            stored.status.success(),
            "{}\nthe keyring said:\n{}",
            String::from_utf8_lossy(&stored.stderr),
            std::fs::read_to_string(self.root.join("keyring.log")).unwrap_or_default()
        );
    }

    /// The value two runs agree on: libsecret before 0.21.8 now and then opens
    /// a session whose key the keyring does not share, and prints nothing then.
    fn lookup(&self, attributes: &[&str]) -> Vec<u8> {
        let mut arguments = vec!["lookup"];
        arguments.extend_from_slice(attributes);
        let mut previous = None;
        for _ in 0..6 {
            let answer = self.tool(&arguments, None);
            if !answer.status.success() {
                continue;
            }
            if previous.as_ref() == Some(&answer.stdout) {
                return answer.stdout;
            }
            previous = Some(answer.stdout);
        }
        panic!("no two readings of {attributes:?} agreed");
    }

    /// How many items carry at least the attributes.
    fn count(&self, attributes: &[&str]) -> usize {
        let mut arguments = vec!["search", "--all"];
        arguments.extend_from_slice(attributes);
        let found = self.tool(&arguments, None);
        String::from_utf8_lossy(&found.stdout)
            .lines()
            .filter(|line| line.starts_with("[/"))
            .count()
    }

    fn lock(&self) {
        let locked = harness::confined("dbus-send")
            .args([
                "--session",
                "--print-reply",
                "--dest=org.freedesktop.secrets",
                "/org/freedesktop/secrets",
                "org.freedesktop.Secret.Service.Lock",
                "array:objpath:/org/freedesktop/secrets/collection/login",
            ])
            .env("DBUS_SESSION_BUS_ADDRESS", self.address())
            .output()
            .unwrap();
        assert!(
            locked.status.success(),
            "{}",
            String::from_utf8_lossy(&locked.stderr)
        );
    }
}

impl Drop for Keyring {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn declared(mode: &str, name: &str, attributes: &serde_json::Value) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_output(name, ALICE_FILE);
    fixture.seed_store_mapping(
        "secret-service",
        "item",
        mode,
        ("alice", name),
        &json!({ "attributes": attributes, "label": null }),
        &json!({}),
    );
    fixture
}

#[test]
fn a_scheduled_retry_publishes_without_rotating_again_after_a_timeout() {
    if !present("scheduled rotation") || !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = declared(
        "safix-to-secret-service",
        "api-token",
        &json!({"account": "alice"}),
    );
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    fixture.seed_generator(
        "api-token",
        ALICE_FILE,
        &[],
        &json!({
            "script": "openssl rand -hex 8 > \"$out/api-token\"",
            "network": false, "runtimeInputs": ["openssl"],
            "prompts": {}, "dependencies": [], "files": {},
            "share": false, "validation": null, "description": null,
        }),
    );
    fixture.declare_rotation("hourly", 3600);
    fixture.govern("alice", "api-token", "hourly", 3600);
    fixture.stamp("alice", "api-token", 1);
    let spool = fixture.secret_service_spool();
    std::fs::create_dir_all(&spool).unwrap();
    std::fs::write(spool.join("no-service"), []).unwrap();
    let tick = |env: &[(String, String)]| {
        fixture.run_sync(
            &["rotate", "--due", "--deploy", "--yes"],
            NOTHING_TO_FEED,
            &borrowed(env),
        )
    };
    let before = fixture.head();
    tick(&fixture.secret_service_env())
        .expect_refusal("a timeout must fail the scheduled run")
        .says("no Secret Service answered within");
    let rotated = fixture.head();
    assert_ne!(before, rotated, "the failed publication undid the rotation");
    let token = fixture
        .run(&["get", "alice", "api-token"])
        .expect_success("read the rotated token");
    let keyring = Keyring::start(&fixture, true);
    tick(&keyring.env()).expect_success("retry with the real keyring available");
    assert_eq!(fixture.head(), rotated, "the retry minted a second value");
    assert!(
        keyring.lookup(&["account", "alice"]) == token.stdout,
        "the retry did not publish the committed token"
    );
}

/// A push stores the value through standard input, a newline included, and a
/// second push with a new value updates the one item in place.
#[test]
fn a_push_round_trips_and_updates_in_place() {
    if !present("a_push_round_trips_and_updates_in_place") {
        return;
    }
    let fixture = declared(
        "safix-to-secret-service",
        "push-me",
        &json!({ "service": "grafana", "account": "alice" }),
    );
    let keyring = Keyring::start(&fixture, true);
    let extra = keyring.env();
    let extra = borrowed(&extra);

    fixture
        .run_with(&["set", "alice", "push-me"], "first value\n")
        .expect_success("seeding the safix side");
    fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_success("a push through the real secret-tool")
        .says("safix-to-secret-service  updated");
    let attributes = ["account", "alice", "service", "grafana"];
    assert_eq!(keyring.lookup(&attributes), b"first value\n");

    fixture
        .run_with(&["set", "alice", "push-me"], "second value")
        .expect_success("changing the safix side");
    fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_success("a second push")
        .says("updated");
    assert_eq!(keyring.lookup(&attributes), b"second value");
    assert_eq!(keyring.count(&attributes), 1, "the update added an item");
}

/// A pull reads the item's bytes into safix.
#[test]
fn a_pull_reads_the_item_into_safix() {
    if !present("a_pull_reads_the_item_into_safix") {
        return;
    }
    let fixture = declared(
        "secret-service-to-safix",
        "pull-me",
        &json!({ "service": "smtp", "account": "alice" }),
    );
    let keyring = Keyring::start(&fixture, true);
    keyring.store(
        "smtp",
        &["service", "smtp", "account", "alice"],
        b"from the keyring",
    );
    let extra = keyring.env();
    let extra = borrowed(&extra);

    fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_success("a pull through the real secret-tool")
        .says("pulled");
    assert_eq!(fixture.value(ALICE_FILE, "pull-me"), "from the keyring");
}

/// A two-way mapping's memory is a companion item carrying only the reserved
/// attribute, and it does not hold the value.
#[test]
fn a_two_way_memory_is_a_companion_item() {
    if !present("a_two_way_memory_is_a_companion_item") {
        return;
    }
    let fixture = declared("two-way", "both-ways", &json!({ "service": "matrix" }));
    let keyring = Keyring::start(&fixture, true);
    let extra = keyring.env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "both-ways"], "agreed-value")
        .expect_success("seeding the safix side");

    fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_success("a two-way run")
        .says("two-way  updated");
    let memory = keyring.lookup(&["safix-sync-state", "service=matrix"]);
    assert!(!memory.is_empty(), "no companion item was written");
    assert!(
        !String::from_utf8_lossy(&memory).contains("agreed-value"),
        "the companion item holds the value"
    );
    assert_eq!(keyring.count(&["service", "matrix"]), 1);

    fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_success("a second two-way run")
        .says("unchanged");
}

/// A locked keyring is refused naming the unlock command, before any write.
#[test]
fn a_locked_keyring_is_refused() {
    if !present("a_locked_keyring_is_refused") {
        return;
    }
    let fixture = declared(
        "safix-to-secret-service",
        "push-me",
        &json!({ "service": "grafana" }),
    );
    let keyring = Keyring::start(&fixture, true);
    keyring.store("grafana", &["service", "grafana"], b"held-before");
    keyring.lock();
    let extra = keyring.env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");

    let run = fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a push into a locked keyring");
    run.says("is locked");
    run.says("secret-tool search --unlock service grafana");
    assert_eq!(
        keyring.count(&["service", "grafana"]),
        1,
        "a locked run added an item"
    );
}

/// Attributes naming several items refuse; a write over a wider item refuses.
#[test]
fn ambiguous_and_wider_items_are_refused() {
    if !present("ambiguous_and_wider_items_are_refused") {
        return;
    }
    let fixture = declared(
        "safix-to-secret-service",
        "push-me",
        &json!({ "service": "smtp" }),
    );
    let keyring = Keyring::start(&fixture, true);
    keyring.store("one", &["service", "smtp", "host", "a"], b"first");
    let extra = keyring.env();
    let extra = borrowed(&extra);
    fixture
        .run_with(&["set", "alice", "push-me"], "safix-value")
        .expect_success("seeding the safix side");

    let wider = fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a push over an item with more attributes");
    wider.says("also carries the attributes host");
    assert_eq!(
        keyring.count(&["service", "smtp"]),
        1,
        "a twin item was added"
    );
    assert_eq!(keyring.lookup(&["service", "smtp", "host", "a"]), b"first");

    keyring.store("two", &["service", "smtp", "host", "b"], b"second");
    let ambiguous = fixture
        .run_sync(&["sync", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a push to an ambiguous address");
    ambiguous.says("match 2 items");
    assert_eq!(keyring.count(&["service", "smtp"]), 2);
}

/// A bus on which nothing provides the Secret Service refuses the run before
/// any mapping is read, carrying what `secret-tool` said. Here it answers and
/// exits; where it does not exit, the opening question's deadline is what
/// refuses, which `secret_service.rs` drives through the stub.
#[test]
fn a_bus_with_no_secret_service_is_refused() {
    if !present("a_bus_with_no_secret_service_is_refused") {
        return;
    }
    let fixture = declared(
        "safix-to-secret-service",
        "push-me",
        &json!({ "service": "grafana" }),
    );
    let keyring = Keyring::start(&fixture, false);
    let extra = keyring.env();
    let extra = borrowed(&extra);

    fixture
        .run_sync(&["audit", "secret-service"], NOTHING_TO_FEED, &extra)
        .expect_refusal("a run on a bus with no Secret Service")
        .says("reached no Secret Service")
        .says("org.freedesktop.secrets was not provided by any .service files");
}
