//! `safix sync gopass` and `safix sync passage` through the real tools.
//!
//! `pass_tree.rs` drives a stand-in that answers what safix sends because it was
//! written to; this file is the other half, so a change in either tool's
//! options, its reading of standard input or its wording turns
//! `checks.safix-pass-tree-cli` red.
//!
//! # The stores are created here and nowhere else
//!
//! The gopass store is initialised under the fixture's scratch directory
//! against a gpg key minted there, and the passage store and its identity sit
//! beside it. Every run names those directories, and
//! `harness::refuse_a_real_tool` fails one that names no tool.
//!
//! Absent rather than trivially green where the tools are not installed:
//! `checks.safix-pass-tree-cli` supplies gopass, passage and gnupg.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Output, Stdio};

use harness::{ALICE_FILE, Fixture, borrowed};
use serde_json::json;

fn installed(tool: &str) -> bool {
    let present = harness::confined(tool)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !present {
        println!("{tool} is not installed; this test asserts nothing about it on this machine");
    }
    present
}

/// One real store with one mapping, and the environment its tool needs.
struct Store {
    fixture: Fixture,
    tool: &'static str,
    env: Vec<(String, String)>,
}

impl Store {
    fn new(tool: &'static str, mode: &str, fields: &serde_json::Value) -> Self {
        let mut fixture = Fixture::new();
        fixture.seed_output("token", ALICE_FILE);
        fixture.seed_store_mapping(
            tool,
            "web",
            mode,
            ("alice", "token"),
            &json!({ "path": "team/web" }),
            fields,
        );
        let root = fixture.scratch_dir("store");
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let env = if tool == "passage" {
            fixture.store_settings_are(tool, json!({ "store": root }));
            let (_, identity) = fixture.new_identity("passage");
            vec![
                ("SAFIX_PASSAGE".to_owned(), "passage".to_owned()),
                ("PASSAGE_DIR".to_owned(), text(&root)),
                ("PASSAGE_IDENTITIES_FILE".to_owned(), text(&identity)),
            ]
        } else {
            let gnupg = fixture.scratch_dir("gnupg");
            {
                std::fs::set_permissions(&gnupg, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            // gopass takes its store from any of these before GOPASS_HOMEDIR, so
            // one left to the operator's environment is the operator's store.
            let inside = |name: &str| text(&fixture.scratch_dir(name));
            vec![
                ("PASSWORD_STORE_DIR".to_owned(), text(&root)),
                ("XDG_CONFIG_HOME".to_owned(), inside("xdg-config")),
                ("XDG_DATA_HOME".to_owned(), inside("xdg-data")),
                ("XDG_CACHE_HOME".to_owned(), inside("xdg-cache")),
                ("XDG_STATE_HOME".to_owned(), inside("xdg-state")),
                ("SAFIX_GOPASS".to_owned(), "gopass".to_owned()),
                ("GOPASS_HOMEDIR".to_owned(), text(&root)),
                ("GNUPGHOME".to_owned(), text(&gnupg)),
                ("GOPASS_NO_REMINDER".to_owned(), "1".to_owned()),
            ]
        };
        let store = Self { fixture, tool, env };
        if tool == "gopass" {
            store.run(
                "gpg",
                &[
                    "--batch",
                    "--passphrase",
                    "",
                    "--quick-generate-key",
                    "safix fixture <fixture@example.invalid>",
                    "default",
                    "default",
                    "never",
                ],
                None,
            );
            store.run(
                "gopass",
                &[
                    "--yes",
                    "init",
                    "--crypto",
                    "gpgcli",
                    "--storage",
                    "fs",
                    "fixture@example.invalid",
                ],
                None,
            );
        }
        store
    }

    fn run(&self, program: &str, arguments: &[&str], body: Option<&str>) -> Output {
        let mut child = harness::confined(program)
            .args(arguments)
            .env("HOME", &self.fixture.work)
            .envs(self.env.iter().cloned())
            .stdin(if body.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(body) = body {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
        }
        let finished = child.wait_with_output().unwrap();
        assert!(
            finished.status.success(),
            "{program} {arguments:?} failed: {}",
            String::from_utf8_lossy(&finished.stderr)
        );
        finished
    }

    /// What the tool itself shows for one entry.
    fn shown(&self, path: &str) -> String {
        let arguments: &[&str] = if self.tool == "gopass" {
            &["show", "--noparsing", path]
        } else {
            &["show", path]
        };
        String::from_utf8(self.run(self.tool, arguments, None).stdout).unwrap()
    }

    /// The person stores one entry with their own tool.
    fn person_stores(&self, path: &str, body: &str) {
        self.run(
            self.tool,
            &["insert", "--multiline", "--force", path],
            Some(body),
        );
    }

    fn safix_holds(&self, value: &str) {
        self.fixture
            .run_with(&["set", "alice", "token"], value)
            .expect_success("seeding the safix side");
    }

    fn sync(&self) -> harness::Run {
        self.fixture
            .run_sync(&["sync", self.tool], "", &borrowed(&self.env))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.tool == "gopass" {
            let _ = harness::confined("gpgconf")
                .args(["--kill", "all"])
                .envs(self.env.iter().cloned())
                .status();
        }
    }
}

/// Values of every shape come back as they were sent, and the tool's own reader
/// shows the value on its first line with the fields after it.
fn values_and_fields_round_trip(tool: &'static str) {
    if !installed(tool) {
        return;
    }
    let store = Store::new(
        tool,
        &format!("safix-to-{tool}"),
        &json!({ "username": "alice@example.com" }),
    );
    for value in ["one line", "ends in a newline\n", "two\nlines", "k: v\nx"] {
        store.safix_holds(value);
        store.sync().expect_success(value).says("updated");
        assert_eq!(
            store.shown("team/web").trim_end_matches('\n'),
            format!("{value}\n\nlogin: alice@example.com"),
        );
        store.sync().expect_success(value).says("unchanged");
    }
}

/// A two-way mapping starts from the person's entry, follows what they change,
/// and an entry nobody declared is reported and left.
fn a_two_way_mapping_follows_the_person(tool: &'static str) {
    if !installed(tool) {
        return;
    }
    let store = Store::new(tool, "two-way", &json!({}));
    store.person_stores("someone/else", "theirs");
    store.safix_holds("agreed");
    store
        .sync()
        .expect_success("the first run")
        .says("updated")
        .says("someone/else");
    store.person_stores("team/web", "changed by hand");
    store.sync().expect_success("the second run").says("pulled");
    assert_eq!(store.fixture.value(ALICE_FILE, "token"), "changed by hand");
    assert_eq!(store.shown("someone/else").trim_end(), "theirs");
}

/// A key that no longer opens the entry refuses, and a folder is absent.
fn what_does_not_decrypt_is_refused(tool: &'static str) {
    if !installed(tool) {
        return;
    }
    let mut store = Store::new(tool, "backup", &json!({}));
    store.person_stores("team/web/nested", "deeper");
    store.safix_holds("ours");
    store.sync().expect_success("a folder is no entry");
    assert_eq!(store.shown("team/web").trim_end(), "ours");

    let elsewhere = if tool == "gopass" {
        let empty = store.fixture.scratch_dir("another-gnupg");
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o700)).unwrap();
        ("GNUPGHOME", empty)
    } else {
        (
            "PASSAGE_IDENTITIES_FILE",
            store.fixture.new_identity("another").1,
        )
    };
    let kept = store.env.clone();
    for (name, value) in &mut store.env {
        if name == elsewhere.0 {
            *value = elsewhere.1.to_string_lossy().into_owned();
        }
    }
    store.safix_holds("ours, later");
    store
        .sync()
        .expect_refusal("a run without the key")
        .says("the entry did not decrypt");
    store.env = kept;
    assert_eq!(store.shown("team/web").trim_end(), "ours");
}

#[test]
fn gopass_round_trips_values_and_fields() {
    values_and_fields_round_trip("gopass");
}

#[test]
fn passage_round_trips_values_and_fields() {
    values_and_fields_round_trip("passage");
}

#[test]
fn gopass_two_way_follows_the_person() {
    a_two_way_mapping_follows_the_person("gopass");
}

#[test]
fn passage_two_way_follows_the_person() {
    a_two_way_mapping_follows_the_person("passage");
}

#[test]
fn gopass_refuses_what_does_not_decrypt() {
    what_does_not_decrypt_is_refused("gopass");
}

#[test]
fn passage_refuses_what_does_not_decrypt() {
    what_does_not_decrypt_is_refused("passage");
}

/// gopass with no store refuses the run naming what the operator runs.
#[test]
fn gopass_with_no_store_is_refused() {
    if !installed("gopass") {
        return;
    }
    let mut store = Store::new("gopass", "safix-to-gopass", &json!({}));
    let empty = store.fixture.scratch_dir("no-store");
    for (name, value) in &mut store.env {
        if name == "GOPASS_HOMEDIR" || name == "PASSWORD_STORE_DIR" {
            *value = empty.to_string_lossy().into_owned();
        }
    }
    store
        .sync()
        .expect_refusal("gopass with no store")
        .says("no initialised store");
}

#[path = "support/store_cases.rs"]
mod cases;

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    check_store("passage");
}

#[test]
fn gopass_contract() {
    if cases::enabled() {
        check_store("gopass");
    }
}

fn check_store(tool: &'static str) {
    cases::modes(tool, |mode| {
        let store = Store::new(tool, mode, &json!({}));
        cases::Cases {
            fixture: &store.fixture,
            target: tool,
            env: &store.env,
            feed: "",
            other: &|text| store.person_stores("team/web", text),
        }
        .at_address(
            mode,
            |moved| {
                let name = if tool == "passage" {
                    "store/team/web.age"
                } else {
                    "store/team/web.gpg"
                };
                Fixture::relocate(&store.fixture.scratch(name), moved);
            },
            None,
        );
    });
}
