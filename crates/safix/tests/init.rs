//! `safix init`: what the scaffolded `safix.toml` holds, which identity it
//! names, and what it refuses to touch.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::path::{Path, PathBuf};

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring nothing: the fixture's policy is removed.
fn bare() -> Fixture {
    let fixture = Fixture::new();
    fixture.git(&["rm", "-q", ".sops.yaml"]);
    fixture.git(&["commit", "-q", "-m", "nothing declared"]);
    fixture
}

/// The identity file the fixture minted alice's key into.
fn alice_identity(fixture: &Fixture) -> PathBuf {
    fixture.work.join("age-key.txt")
}

fn init(fixture: &Fixture, arguments: &[&str], identity: &Path) -> Run {
    let mut words = vec!["init"];
    words.extend_from_slice(arguments);
    fixture.run_graphical_env(
        &words,
        &[NO_NIX, ("SAFIX_AGE_KEY_FILE", identity.to_str().unwrap())],
    )
}

#[test]
fn set_without_a_project_policy_points_to_fix_before_prompting() {
    let fixture = bare();
    std::fs::write(fixture.repo.join(".env"), "TOKEN=\n").unwrap();
    init(
        &fixture,
        &["--from", ".env", "--user", "alice", "--yes"],
        &alice_identity(&fixture),
    )
    .expect_success("initialise the project");
    std::fs::remove_file(fixture.repo.join(".sops.yaml")).unwrap();
    let refused = fixture
        .run_graphical_env(&["set", "alice", "token"], &[NO_NIX])
        .expect_refusal("set before fix");
    refused.says("safix fix");
    refused.silent_about("value: ");
    assert_eq!(refused.refusal_code(), "no_creation_rule");
}

#[test]
fn init_writes_names_and_never_values() {
    let fixture = bare();
    std::fs::write(
        fixture.repo.join(".env"),
        "ZETA=zeta-canary-1\nALPHA='alpha-canary-2'\nNodeEnv=node-canary-3\n",
    )
    .unwrap();
    let ran = init(
        &fixture,
        &["--from", ".env", "--yes"],
        &alice_identity(&fixture),
    )
    .expect_success("init");

    let written = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    let committed = fixture.git(&["show", "HEAD"]);
    for text in [
        written.as_str(),
        committed.as_str(),
        ran.combined().as_str(),
    ] {
        assert!(!text.contains("canary"), "a value escaped: {text}");
    }
    let zeta = written.find("ZETA = {}").expect("ZETA is declared");
    let alpha = written.find("ALPHA = {}").expect("ALPHA is declared");
    assert!(zeta < alpha, "keys keep source order:\n{written}");
    assert!(
        written.contains("nodeenv = { variable = \"NodeEnv\" }"),
        "{written}"
    );
    assert!(written.contains(&fixture.alice), "{written}");
    assert_eq!(
        fixture.git(&["log", "-1", "--format=%s"]).trim(),
        "feat(safix): initialise declarations"
    );
    assert!(fixture.repo.join(".sops.yaml").exists());
}

#[test]
fn init_mints_an_identity_only_when_none_exists() {
    let fixture = bare();
    let existing = alice_identity(&fixture);
    let before = std::fs::read(&existing).unwrap();
    init(&fixture, &["--yes"], &existing).expect_success("init with an identity");
    assert_eq!(std::fs::read(&existing).unwrap(), before);
    let written = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    assert!(written.contains(&fixture.alice), "{written}");

    let other = bare();
    let fresh = custody(&other).join("keys.txt");
    init(&other, &["--yes"], &fresh)
        .expect_success("init without an identity")
        .says("minted an identity");
    let minted = std::fs::read_to_string(&fresh).unwrap();
    assert_eq!(minted.matches("AGE-SECRET-KEY-").count(), 1);
    let recipient = minted
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .unwrap();
    let written = std::fs::read_to_string(other.repo.join("safix.toml")).unwrap();
    assert!(written.contains(recipient), "{written}");

    // A file holding no identity yet is appended to rather than replaced: what
    // it held is still there, ahead of the identity minted after it.
    let annotated = bare();
    let kept = custody(&annotated).join("keys.txt");
    std::fs::write(&kept, "# kept by hand\n").unwrap();
    std::fs::set_permissions(&kept, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    init(&annotated, &["--yes"], &kept)
        .expect_success("init beside a file holding no identity")
        .says("minted an identity");
    let grown = std::fs::read_to_string(&kept).unwrap();
    assert!(
        grown.starts_with("# kept by hand\n"),
        "minting replaced what the identity file held"
    );
    assert_eq!(grown.matches("AGE-SECRET-KEY-").count(), 1);
}

/// An owner-only directory under the fixture for an identity file.
fn custody(fixture: &Fixture) -> PathBuf {
    let custody = fixture.work.join("custody");
    std::fs::create_dir_all(&custody).unwrap();
    std::fs::set_permissions(
        &custody,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    custody
}

#[test]
fn a_second_init_is_refused() {
    let fixture = bare();
    let identity = alice_identity(&fixture);
    init(&fixture, &["--yes"], &identity).expect_success("the first init");
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let refusal = init(&fixture, &["--yes"], &identity);
    assert_eq!(refusal.refusal_code(), "init_declarations_exist");
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
}

#[test]
fn init_beside_a_flake_edits_no_nix() {
    let fixture = bare();
    let flake = "{ outputs = _: { }; }\n";
    std::fs::write(fixture.repo.join("flake.nix"), flake).unwrap();
    fixture.git(&["add", "-f", "flake.nix"]);
    fixture.git(&["commit", "-q", "-m", "a flake"]);

    init(&fixture, &["--yes"], &alice_identity(&fixture))
        .expect_success("init")
        .says("flake.safix.declarationFile = ./safix.toml;")
        .says("modules = [ { flake.safix.declarationFile = ./safix.toml; } ];");
    assert_eq!(
        std::fs::read_to_string(fixture.repo.join("flake.nix")).unwrap(),
        flake
    );
    assert_eq!(
        fixture
            .git(&["show", "--name-only", "--format=", "HEAD"])
            .trim(),
        ".sops.yaml\nsafix.toml"
    );
}

#[test]
fn an_unmappable_key_is_refused_at_init() {
    for key in ["LD_PRELOAD", "_X"] {
        let fixture = bare();
        std::fs::write(fixture.repo.join(".env"), format!("{key}=value\n")).unwrap();
        let head = fixture.git(&["rev-parse", "HEAD"]);
        let refusal = init(
            &fixture,
            &["--from", ".env", "--yes"],
            &alice_identity(&fixture),
        );
        assert_eq!(refusal.refusal_code(), "import_key_unmappable", "{key}");
        assert!(!fixture.repo.join("safix.toml").exists());
        assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
    }
}

#[test]
fn a_repository_without_declarations_points_to_init() {
    let fixture = Fixture::new();
    std::fs::remove_file(fixture.repo.join("flake.nix")).unwrap();
    for arguments in [&["set", "alice", "token"][..], &["check"], &["list"]] {
        let run = fixture.run(arguments);
        assert!(!run.succeeded());
        assert!(
            run.stderr.contains("safix init") && !run.stderr.contains("evaluate"),
            "{}",
            run.stderr
        );
    }
}
