//! `safix sync gopass` and `safix sync passage` against the stand-in
//! `tests/support/pass-tree-stub.rs`, whose header says how its answers were
//! measured. `pass_tree_cli.rs` drives the same adapter through both real tools.
//!
//! Every test here runs once per tool: what differs between them is in the
//! adapter, and a claim one of them stopped keeping fails naming it.
//!
//! Every expectation is asserted against a literal written in this file.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::PathBuf;

use harness::stubbed::Stubbed;
use serde_json::json;

const TOOLS: [&str; 2] = ["gopass", "passage"];

/// A stand-in store of one tool, declared with one mapping.
struct Store {
    stubbed: Stubbed,
}

impl Store {
    fn new(tool: &'static str, mode: &str, fields: &serde_json::Value) -> Self {
        let mut stubbed = Stubbed::new(
            tool,
            "safix-pass-tree-stub",
            mode,
            &json!({ "path": "team/web" }),
        );
        stubbed.fixture.forget_store(tool);
        stubbed.fixture.seed_store_mapping(
            tool,
            "web",
            mode,
            ("alice", "token"),
            &json!({ "path": "team/web" }),
            fields,
        );
        stubbed
            .env
            .push(("SAFIX_PASS_TREE_STUB_AS".to_owned(), tool.to_owned()));
        let root = stubbed.spool("gopass-store");
        std::fs::create_dir_all(&root).unwrap();
        if tool == "passage" {
            let (_, identity) = stubbed.fixture.new_identity("passage");
            stubbed.env.push((
                "PASSAGE_IDENTITIES_FILE".to_owned(),
                identity.to_string_lossy().into_owned(),
            ));
            stubbed
                .fixture
                .store_settings_are(tool, json!({ "store": root }));
        }
        Self { stubbed }
    }

    fn file(&self, path: &str) -> PathBuf {
        self.stubbed
            .spool("gopass-store")
            .join(format!("{path}.age"))
    }

    fn seed(&self, path: &str, body: &str) {
        let file = self.file(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, body).unwrap();
    }

    fn holds(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.file(path)).ok()
    }

    fn switch(&self, name: &str, contents: &str) {
        self.stubbed.switch(name, contents);
    }

    fn mutations(&self) -> String {
        self.stubbed.recorded("mutations")
    }

    fn safix_holds(&self, value: &str) {
        self.stubbed.safix_holds(value);
    }

    fn sync(&self) -> harness::Run {
        self.stubbed.sync()
    }
}

/// A push writes the value and its fields on standard input, in the layout
/// `pass` readers know, and a second run writes nothing.
#[test]
fn a_push_writes_the_value_and_fields_on_standard_input() {
    for tool in TOOLS {
        let store = Store::new(
            tool,
            &format!("safix-to-{tool}"),
            &json!({ "username": "alice@example.com" }),
        );
        store.safix_holds("pushed-value\nsecond line");
        store.switch("forbidden", "pushed-value\nalice@example.com");
        let run = store.sync().expect_success(tool);
        run.says("updated");
        run.silent_about("pushed-value");
        let held = store.holds("team/web").unwrap();
        assert_eq!(
            held.trim_end_matches('\n'),
            "pushed-value\nsecond line\n\nlogin: alice@example.com",
            "{tool}"
        );
        store.sync().expect_success(tool).says("unchanged");
        assert_eq!(store.mutations(), "team/web\n", "{tool} was written twice");
    }
}

/// A pull reads the value byte for byte: an entry typed into gopass loses the
/// newline gopass added, and a passage entry keeps what it holds.
#[test]
fn a_pull_reads_what_the_person_stored() {
    for (tool, body, expected) in [
        ("gopass", "typed\n", "typed"),
        ("gopass", "ends in one\n\n", "ends in one\n"),
        ("passage", "typed", "typed"),
        ("passage", "ends in one\n", "ends in one\n"),
    ] {
        let store = Store::new(tool, &format!("{tool}-to-safix"), &json!({}));
        store.seed("team/web", body);
        store.sync().expect_success(tool).says("pulled");
        assert_eq!(store.stubbed.held(), expected, "{tool} read {body:?}");
        assert_eq!(store.mutations(), "", "a pull wrote to {tool}");
    }
}

/// An entry that does not decrypt is refused, and never taken for an absent one
/// a backup may write.
#[test]
fn an_entry_that_does_not_decrypt_is_never_overwritten() {
    for tool in TOOLS {
        let store = Store::new(tool, "backup", &json!({}));
        store.seed("team/web", "theirs\n");
        store.switch("locked", "");
        store.safix_holds("ours");
        store
            .sync()
            .expect_refusal(tool)
            .says("the entry did not decrypt")
            .says(&format!("Run {tool} show"));
        assert_eq!(store.holds("team/web").as_deref(), Some("theirs\n"));
        assert_eq!(store.mutations(), "", "{tool} was written while locked");
    }
}

/// A path that names a folder is absent, not an entry holding the listing.
#[test]
fn a_folder_is_not_an_entry() {
    for tool in TOOLS {
        let store = Store::new(tool, &format!("{tool}-to-safix"), &json!({}));
        store.seed("team/web/nested", "deeper");
        store.sync().expect_refusal(tool).says("is not there");
        assert_eq!(store.mutations(), "", "{tool} was written");
    }
}

/// A store that changed the value on its way in is caught by reading it back.
#[test]
fn a_value_the_store_did_not_keep_is_reported() {
    for tool in TOOLS {
        let store = Store::new(tool, &format!("safix-to-{tool}"), &json!({}));
        store.switch("lossy", "");
        store.safix_holds("whole");
        store
            .sync()
            .expect_refusal(tool)
            .says("did not give back the value");
    }
    let store = Store::new("gopass", "safix-to-gopass", &json!({}));
    store.safix_holds("dos\r\nlines");
    store
        .sync()
        .expect_refusal("a carriage return into gopass")
        .says("carriage return");
    assert_eq!(
        store.mutations(),
        "",
        "gopass was handed a value it changes"
    );
}

/// An entry gopass keeps as an attachment is refused rather than pulled as its
/// own headers.
#[test]
fn a_gopass_attachment_is_refused() {
    let store = Store::new("gopass", "gopass-to-safix", &json!({}));
    store.seed(
        "team/web",
        "\nContent-Disposition: attachment; filename=\"STDIN\"\n\
         Content-Transfer-Encoding: Base64\nbm9sZg==\n",
    );
    store
        .sync()
        .expect_refusal("a pull of an attachment")
        .says("encoded attachment");
}

/// A store that is not there refuses the run before any entry is read.
#[test]
fn a_store_that_is_not_there_refuses_the_run() {
    let store = Store::new("gopass", "safix-to-gopass", &json!({}));
    store.switch("uninitialized", "");
    store
        .sync()
        .expect_refusal("gopass with no store")
        .says("no initialised store")
        .says("gopass setup");
    assert_eq!(store.stubbed.recorded("argv"), "ls --flat\n");

    let mut store = Store::new("passage", "safix-to-passage", &json!({}));
    let absent = store.stubbed.fixture.work.join("no-store");
    store
        .stubbed
        .fixture
        .store_settings_are("passage", json!({ "store": absent }));
    store
        .sync()
        .expect_refusal("passage with no store")
        .says("there is no passage store there");
    assert!(!absent.exists(), "safix created a store");

    let mut store = Store::new("passage", "safix-to-passage", &json!({}));
    for (name, value) in &mut store.stubbed.env {
        if name == "PASSAGE_IDENTITIES_FILE" {
            value.push_str("-absent");
        }
    }
    store
        .sync()
        .expect_refusal("passage with no identities")
        .says("PASSAGE_IDENTITIES_FILE");
}

/// Removing a mapping leaves its entry: it is reported, and never removed.
#[test]
fn an_undeclared_entry_is_reported_and_left() {
    for tool in TOOLS {
        let store = Store::new(tool, "two-way", &json!({}));
        store.seed("someone/else", "theirs\n");
        store.safix_holds("agreed");
        store.sync().expect_success(tool).says("someone/else");
        let record = store.holds("team/web.safix-sync-state").unwrap();
        assert!(record.starts_with("safix-sync-v2 "), "{tool}: {record}");
        assert_eq!(store.holds("someone/else").as_deref(), Some("theirs\n"));

        store.seed("team/web", "moved\n");
        store.sync().expect_success(tool).says("pulled");
    }
}
