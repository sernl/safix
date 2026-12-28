//! A machine granted secrets before its recipient is known, seen from the
//! repository: what a write says, what `check` reports, and `fix` once the
//! host has printed its recipient.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{Fixture, SHARED_FILE};
use serde_json::json;

const MEMBERS: &[&str] = &["alice", "bob", "web"];

/// A file for alice, bob and the pending machine `web`, encrypted to the two
/// people alone.
fn awaiting() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.set_audience(SHARED_FILE, MEMBERS, &[&alice, &bob]);
    fixture.declare_pending_machine("web", &[SHARED_FILE]);
    fixture
}

#[test]
fn a_value_written_before_enrolment_reaches_the_host_through_fix() {
    let mut fixture = awaiting();
    fixture
        .set("alice", "wifi-psk", "before enrolment")
        .expect_success("a value the holder can read")
        .says("web is pending, so it cannot read this yet; `safix fix` admits it");

    let report = fixture.run(&["check"]);
    assert_eq!(report.code, Some(1), "{}", report.stderr);
    report.says("web is pending: no recipient is declared for it");
    report.says(&format!(
        "is not yet among those who can open:\n    - {SHARED_FILE}"
    ));
    report.silent_about("is not encrypted to the audience declared for it");
    let document = fixture.run(&["check", "--json"]).json();
    assert_eq!(document["ok"], false);
    let finding = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "safix::check::machine_pending")
        .unwrap();
    assert_eq!(finding["fails"], true);
    assert_eq!(finding["machine"], "web");
    assert_eq!(finding["files"], json!([SHARED_FILE]));

    let (recipient, identity) = fixture.new_identity("web");
    let (alice, bob) = (fixture.alice.clone(), fixture.bob.clone());
    fixture.declare_machine("web", Some(&recipient));
    // The harness renders each policy anchor from a declaration of that name.
    fixture.declare_person("web", &recipient);
    fixture.set_audience(SHARED_FILE, MEMBERS, &[&alice, &bob, &recipient]);
    fixture.write_policy_agreeing(MEMBERS);
    fixture
        .run(&["check"])
        .says(&format!(
            "{SHARED_FILE} is not encrypted to the audience declared for it"
        ))
        .silent_about("is pending");
    fixture
        .run(&["fix", "--yes"])
        .expect_success("fix admits the enrolled machine");

    let opened = harness::confined("sops")
        .args(["decrypt", "--extract", "[\"wifi-psk\"]"])
        .arg(fixture.repo.join(SHARED_FILE))
        .env("SOPS_AGE_KEY_FILE", &identity)
        .output()
        .unwrap();
    assert!(opened.status.success(), "the host cannot open its file");
    assert_eq!(opened.stdout, b"before enrolment");
}

#[test]
fn generate_and_rotate_say_which_machine_cannot_read_what_they_wrote() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = awaiting();
    fixture.seed_generator(
        "minted",
        SHARED_FILE,
        &[],
        &json!({
            "script": "head -c 16 /dev/urandom | base64 > \"$out/minted\"",
            "network": false,
            "runtimeInputs": ["coreutils"],
            "prompts": {}, "dependencies": [], "files": {},
            "share": false, "validation": null, "description": null,
        }),
    );
    for verb in [
        &["generate", "alice", "minted"][..],
        &["rotate", "--yes", "alice", "minted"],
    ] {
        fixture
            .run(verb)
            .expect_success(verb[0])
            .says("web is pending, so it cannot read this yet");
    }
}

/// A machine with nothing granted to it is still reported, and a fleet with no
/// pending machine is not told about one.
#[test]
fn check_reports_a_pending_machine_nothing_is_granted_to() {
    let mut fixture = Fixture::new();
    fixture.declare_machine("deck", None);
    fixture.run(&["check"]).silent_about("is pending");
    fixture.declare_pending_machine("web", &[]);
    let report = fixture.run(&["check"]);
    assert_eq!(report.code, Some(1));
    report.says("web is pending");
    report.silent_about("is not yet among those who can open");
}
