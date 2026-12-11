//! An encrypted file a declaration change left behind, under both declaration
//! sources.
//!
//! Narrowing an entry moves it to the file of its new audience. When nothing
//! else was placed in the old file, nothing names it any more: `fix` does not
//! re-wrap it, and it stays encrypted to the old audience. `check` has to say
//! so, name who can still open it, and never present removing it as a
//! revocation; `fix` has to leave it alone whether or not its value matches
//! the one now placed.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use serde_json::Value;

use harness::{ALICE_FILE, Fixture, Run, SHARED_FILE};

const STRANDED: &str = "safix::check::stranded_value";

/// The one stranded-value finding a `check --json` run reports for `file`.
fn stranded(run: &Run, file: &str) -> Value {
    let document = run.json();
    let found: Vec<&Value> = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] == STRANDED && finding["file"] == file)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "not exactly one stranded-value finding for {file}: {document:#}"
    );
    found[0].clone()
}

/// The prose a stranded file gets, read off a text report.
fn says_stranded(report: &Run, file: &str, entry: &str, declared_in: &str) {
    report.says(&format!(
        "{file} holds a value of '{entry}', and nothing declared in {declared_in} places a value in that file."
    ));
    report.says("can open it and is outside the current audience of what it holds:");
    report.says("It does not take it");
    report.says("out of git history: every commit that holds it still opens with those keys.");
    report.says(&format!("git rm -- {file}"));
}

// ── a flake's declarations ────────────────────────────────────────────────

/// `fleet-token` shared by alice and bob in a file that holds nothing else,
/// then narrowed to alice: its placement names alice's own file, and the
/// shared file is named by nothing.
fn narrowed(fixture: &mut Fixture) {
    fixture.seed_shared("fleet-token", SHARED_FILE);
    fixture.make_sops_file(SHARED_FILE, &["fleet-token"]);
    fixture.unshare_from("fleet-token", "alice", ALICE_FILE);
    fixture.forget_file(SHARED_FILE);
}

#[test]
fn a_narrowed_shared_entry_strands_its_old_file_naming_who_can_still_open_it() {
    let mut fixture = Fixture::new();
    narrowed(&mut fixture);

    let report = fixture.run(&["check"]);
    assert_eq!(report.code, Some(1), "check passed over a stranded file");
    says_stranded(&report, SHARED_FILE, "fleet-token", "flake.safix.users");
    assert!(
        report.stderr.lines().any(|line| line == "    - bob"),
        "bob is not named as a reader outside the audience:\n{}",
        report.stderr
    );
    report.says("safix set alice fleet-token");

    let json = fixture.run(&["check", "--json"]);
    let finding = stranded(&json, SHARED_FILE);
    assert_eq!(finding["fails"], true);
    assert_eq!(finding["inVault"], false);
    assert_eq!(finding["entries"], serde_json::json!(["fleet-token"]));
    assert_eq!(finding["beyond"]["named"], serde_json::json!(["bob"]));
    assert_eq!(finding["beyond"]["orphaned"], serde_json::json!([]));
    assert_eq!(
        finding["mints"],
        serde_json::json!([{ "carrier": "alice", "name": "fleet-token", "generated": false }])
    );
    let alice_token = json.json()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["user"] == "alice" && entry["name"] == "fleet-token")
        .cloned()
        .expect("alice holds fleet-token");
    assert_eq!(alice_token["strandedIn"], serde_json::json!([SHARED_FILE]));

    let explained = fixture.run(&["check", "--explain"]);
    explained.says(&format!(
        "alice fleet-token: valueless; typed; an earlier value stranded in {SHARED_FILE}"
    ));
}

/// A person removed from the declarations still holds the key the old file
/// is wrapped to; nothing names them, so the key is shown as it is.
#[test]
fn a_removed_user_is_reported_by_the_key_they_still_hold() {
    let mut fixture = Fixture::new();
    narrowed(&mut fixture);
    fixture.forget_user("bob");

    let json = fixture.run(&["check", "--json"]);
    let finding = stranded(&json, SHARED_FILE);
    assert_eq!(finding["beyond"]["named"], serde_json::json!([]));
    assert_eq!(
        finding["beyond"]["orphaned"],
        serde_json::json!([fixture.bob.clone()])
    );

    let report = fixture.run(&["check"]);
    report.says("can open it and answers to no declared subject:");
    report.says(&fixture.bob);
}

/// A new value in the entry's new file leaves the old one exactly where it
/// was: `fix` re-wraps only what a placement names, and the report stands.
#[test]
fn an_old_file_with_a_different_value_is_reported_and_left_in_place_by_fix() {
    let mut fixture = Fixture::new();
    narrowed(&mut fixture);
    fixture
        .set("alice", "fleet-token", "CANARY-the-new-value")
        .expect_success("minting the value the narrowed audience holds");
    let before = std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap();

    let report = fixture.run(&["check"]);
    assert_eq!(report.code, Some(1));
    says_stranded(&report, SHARED_FILE, "fleet-token", "flake.safix.users");

    converge(&fixture);
    assert_eq!(
        std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap(),
        before,
        "fix touched a file no placement names"
    );
    stranded(&fixture.run(&["check", "--json"]), SHARED_FILE);
}

/// The old file holding the very value now placed is reported the same way,
/// and `fix` leaves it too: whether the two match is a question only a
/// decryption answers, and a file the old audience can open is theirs whether
/// or not its twin exists.
#[test]
fn an_old_file_with_the_identical_value_is_reported_and_left_in_place_by_fix() {
    let mut fixture = Fixture::new();
    narrowed(&mut fixture);
    fixture.make_sops_file(ALICE_FILE, &["api-token", "mail-password", "fleet-token"]);
    let new = fixture
        .run(&["get", "alice", "fleet-token"])
        .expect_success("reading the value now placed");
    assert_eq!(new.stdout, b"fixture-value-for-fleet-token");
    let before = std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap();

    let report = fixture.run(&["check"]);
    assert_eq!(report.code, Some(1));
    says_stranded(&report, SHARED_FILE, "fleet-token", "flake.safix.users");

    converge(&fixture);
    assert_eq!(
        std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap(),
        before,
        "fix touched a file no placement names"
    );
    stranded(&fixture.run(&["check", "--json"]), SHARED_FILE);
}

/// Run `fix --yes` with alice and bob declared in the tree the stubbed
/// evaluation reads, so the regenerated policy defines every anchor its rules
/// grant.
fn converge(fixture: &Fixture) {
    fixture.declare_person("alice", &fixture.alice);
    fixture.declare_person("bob", &fixture.bob);
    fixture
        .run(&["fix", "--yes"])
        .expect_success("fix over a tree with a stranded file");
}

// ── a safix.toml ──────────────────────────────────────────────────────────

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

fn toml_run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

fn declare(fixture: &Fixture, users: &str, token: &str) {
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         {users}\
         \n\
         [profiles.default]\n\
         TOKEN = {token}\n",
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", "declare"]);
}

/// `token`, held by alice and shared with bob, given a value, then narrowed
/// to alice by dropping the grant.
fn toml_narrowed(fixture: &Fixture) {
    let both = format!(
        "[users.alice]\nrecipient = \"{}\"\n\n[users.bob]\nrecipient = \"{}\"\n",
        fixture.alice, fixture.bob
    );
    declare(
        fixture,
        &both,
        "{ held_by = \"alice\", shared_with = [\"bob\"] }",
    );
    toml_run(fixture, &["fix", "--yes"], None).expect_success("fix writes the shared rule");
    toml_run(
        fixture,
        &["set", "alice", "token"],
        Some("CANARY-shared-value"),
    )
    .expect_success("setting the shared value");
    assert!(
        fixture.repo.join(SHARED_FILE).exists(),
        "the shared value is not in {SHARED_FILE}"
    );
    declare(fixture, &both, "{ held_by = \"alice\" }");
}

#[test]
fn under_a_declaration_file_a_narrowed_entry_strands_its_old_file() {
    let fixture = Fixture::new();
    toml_narrowed(&fixture);

    let report = toml_run(&fixture, &["check"], None);
    assert_eq!(report.code, Some(1), "check passed over a stranded file");
    says_stranded(
        &report,
        SHARED_FILE,
        "token",
        "a [profiles.<profile>] table of safix.toml",
    );
    report.silent_about("flake.safix");
    report.says("safix set alice token");

    let finding = stranded(&toml_run(&fixture, &["check", "--json"], None), SHARED_FILE);
    assert_eq!(finding["entries"], serde_json::json!(["token"]));
    assert_eq!(finding["beyond"]["named"], serde_json::json!(["bob"]));

    let before = std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap();
    toml_run(&fixture, &["fix", "--yes"], None).expect_success("fix");
    assert_eq!(
        std::fs::read(fixture.repo.join(SHARED_FILE)).unwrap(),
        before,
        "fix touched a file no placement names"
    );
}

#[test]
fn under_a_declaration_file_a_removed_user_is_reported_by_their_key() {
    let fixture = Fixture::new();
    toml_narrowed(&fixture);
    declare(
        &fixture,
        &format!("[users.alice]\nrecipient = \"{}\"\n", fixture.alice),
        "{ held_by = \"alice\" }",
    );

    let finding = stranded(&toml_run(&fixture, &["check", "--json"], None), SHARED_FILE);
    assert_eq!(finding["beyond"]["named"], serde_json::json!([]));
    assert_eq!(
        finding["beyond"]["orphaned"],
        serde_json::json!([fixture.bob.clone()])
    );
}

/// A file every placement names is not stranded, under either source: the
/// report over a converged tree carries no such finding.
#[test]
fn a_converged_tree_strands_nothing() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token", "mail-password"]);
    fixture.make_sops_file(SHARED_FILE, &["wifi-psk"]);
    let json = fixture.run(&["check", "--json"]);
    assert!(
        json.json()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding["code"] != STRANDED),
        "{:#}",
        json.json()
    );
}

// ── a storage root behind a link or inside .git ───────────────────────────

const UNWALKABLE: &str = "safix::check::storage_root_unwalkable";

/// Bytes no SOPS document and no age file starts with, so reading them refuses.
const NOT_CIPHERTEXT: &[u8] = b"\xff\xfe\x00 not a document";

/// Move `link` out of the repository, put a symbolic link to it in its place,
/// and return where it now lives.
fn linked_out(fixture: &Fixture, link: &str) -> std::path::PathBuf {
    let outside = fixture.work.join("outside");
    let linked = fixture.repo.join(link);
    if linked.exists() {
        std::fs::rename(&linked, &outside).unwrap();
    } else {
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    }
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    outside
}

fn plant(path: &std::path::Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, NOT_CIPHERTEXT).unwrap();
}

/// `check` fails naming `at`, refuses nothing, and reports nothing it could
/// only have learnt by reading under it.
fn fenced_at(fixture: &Fixture, at: &str) {
    let run = fixture.run(&["check", "--json"]);
    assert_eq!(run.code, Some(1), "{}", run.combined());
    let document = run.json();
    let findings = document["findings"]
        .as_array()
        .unwrap_or_else(|| panic!("check refused rather than report: {document:#}"));
    assert!(
        findings
            .iter()
            .any(|finding| finding["code"] == UNWALKABLE && finding["at"] == at),
        "{document:#}"
    );
    assert!(
        findings.iter().all(|finding| finding["code"] != STRANDED),
        "{document:#}"
    );
    assert!(!run.combined().contains("outside"), "{}", run.combined());
}

#[test]
fn a_linked_ancestor_of_the_storage_root_is_reported_and_not_followed() {
    let fixture = Fixture::new();
    let outside = linked_out(&fixture, "secrets");
    plant(&outside.join("safix/users/alice/secrets.yaml"));
    plant(&outside.join("safix/shared/alice,bob/secrets.yaml"));
    fenced_at(&fixture, "secrets");
}

#[test]
fn a_linked_storage_root_is_reported_and_not_followed() {
    let fixture = Fixture::new();
    let outside = linked_out(&fixture, "secrets/safix");
    plant(&outside.join("users/alice/secrets.yaml"));
    plant(&outside.join("shared/alice,bob/secrets.yaml"));
    fenced_at(&fixture, "secrets/safix");
}

#[test]
fn a_placement_inside_git_is_reported_and_not_read() {
    let mut fixture = Fixture::new();
    fixture.seed_output("stored", ".git/safix/secrets.yaml");
    plant(&fixture.repo.join(".git/safix/secrets.yaml"));
    fenced_at(&fixture, ".git");
}
