//! `safix set --missing`: which entries it asks for, and what it refuses.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::Fixture;

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// Three required entries without a value, one holding a value, one optional,
/// and one a typed generator mints, declared in `safix.toml` and committed with
/// the policy.
fn six() -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\n\
             [users.alice]\nrecipient = \"{}\"\n\n\
             [profiles.default]\n\
             ALPHA = {{}}\nBRAVO = {{}}\nCHARLIE = {{}}\nDELTA = {{}}\n\
             ECHO = {{ required = false }}\n\
             FOXTROT = {{ type = \"password\", generate = {{ length = 24 }} }}\n",
            fixture.alice
        ),
    )
    .unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare"]);
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "policy"]);
    fixture
        .run_env(&["set", "alice", "delta"], Some("held"), &[NO_NIX])
        .expect_success("set delta");
    fixture
}

fn commits(fixture: &Fixture) -> usize {
    fixture
        .git(&["rev-list", "--count", "HEAD"])
        .trim()
        .parse()
        .unwrap()
}

/// End of input on the terminal, typed after the last answer the run is meant
/// to read: a prompt beyond those reads it and refuses at once, where it would
/// otherwise wait for the terminal for as long as the run is given.
const END_OF_INPUT: &str = "\u{4}";

#[test]
fn set_missing_prompts_for_each_empty_required_entry() {
    let fixture = six();
    let before = commits(&fixture);

    let ran = fixture.run_sync(
        &["set", "--missing", "alice"],
        &format!("alpha-value\nalpha-value\n\ncharlie-value\ncharlie-value\n{END_OF_INPUT}"),
        &[NO_NIX],
    );
    let output = ran.combined();
    assert!(ran.succeeded(), "{output}");
    assert_eq!(
        output.matches("an empty answer skips it").count(),
        3,
        "one prompt per required entry without a value:\n{output}"
    );
    for asked in ["alpha ->", "bravo ->", "charlie ->"] {
        assert!(output.contains(asked), "{asked} was not asked:\n{output}");
    }
    for spared in ["delta ->", "echo ->", "foxtrot ->"] {
        assert!(!output.contains(spared), "{spared} was asked:\n{output}");
    }
    assert!(
        output.contains("skipped, still without a value: bravo"),
        "{output}"
    );
    assert_eq!(commits(&fixture), before + 2);
}

#[test]
fn set_missing_without_a_terminal_is_refused() {
    let fixture = six();
    let before = commits(&fixture);
    let refusal = fixture.run_graphical_env(&["set", "--missing", "alice"], &[NO_NIX]);
    assert_eq!(refusal.refusal_code(), "missing_needs_terminal");
    assert_eq!(commits(&fixture), before);
}
