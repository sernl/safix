//! A repository or a vault reached through a symbolic link: named by
//! `SAFIX_REPO_ROOT` or `SAFIX_VAULT_ROOT` through one, which is refused, or a
//! repository entered from a working directory named through one, which works
//! as it does from the resolved path.
//!
//! Each link is a real symbolic link to the fixture's repository or vault, so
//! the same tests stand on Linux and on macOS, where `/tmp` and `/var` are such
//! links.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod harness;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use harness::Fixture;

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

const CODE: &str = "storage_path_unwalkable";

/// A repository declaring alice and `API_KEY` in `safix.toml`, with the
/// policy written and everything committed.
fn declared() -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\n\
             name = \"demo\"\n\
             revision = \"1.0\"\n\
             \n\
             [users.alice]\n\
             recipient = \"{}\"\n\
             \n\
             [profiles.default]\n\
             API_KEY = {{}}\n",
            fixture.alice
        ),
    )
    .unwrap();
    commit(&fixture, "declare in safix.toml");
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix writes the policy");
    commit(&fixture, "policy");
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

/// A symbolic link beside the repository that names it.
fn linked(fixture: &Fixture) -> PathBuf {
    let link = fixture.work.join("linked-repo");
    std::os::unix::fs::symlink(&fixture.repo, &link).unwrap();
    link
}

/// The working tree's status and the commit history, so a refused run can
/// be shown to have changed neither.
fn state(fixture: &Fixture) -> (String, String) {
    (
        fixture.git(&["status", "--porcelain", "--ignored"]),
        fixture.git(&["log", "--format=%H"]),
    )
}

/// `safix` run with its working directory at `directory` and no
/// `SAFIX_REPO_ROOT`, so git's answer is the root it uses.
fn from(
    fixture: &Fixture,
    directory: &Path,
    arguments: &[&str],
    stdin: Option<&str>,
) -> (bool, String) {
    let mut command: Command = fixture.command(arguments);
    command
        .current_dir(directory)
        .env_remove("SAFIX_REPO_ROOT")
        .env(NO_NIX.0, NO_NIX.1)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

#[test]
fn a_root_named_through_a_link_is_refused_naming_both_namings() {
    let fixture = declared();
    let link = linked(&fixture);
    let source = fixture.work.join("source.env");
    std::fs::write(&source, "NEW_KEY=CANARY-imported\n").unwrap();
    let before = state(&fixture);
    let named = link.to_str().unwrap();
    let resolved = std::fs::canonicalize(&fixture.repo).unwrap();
    let resolved = resolved.to_str().unwrap();
    let verbs: [&[&str]; 5] = [
        &["list"],
        &["get", "alice", "api_key"],
        &["set", "alice", "api_key"],
        &["import", source.to_str().unwrap(), "--declare"],
        &["check"],
    ];
    for verb in verbs {
        let run = fixture.run_graphical_env(verb, &[NO_NIX, ("SAFIX_REPO_ROOT", named)]);
        let what = verb.join(" ");
        assert!(!run.succeeded(), "{what} succeeded:\n{}", run.combined());
        assert_eq!(run.refusal_code(), CODE, "{what}:\n{}", run.combined());
        let text = squeezed(&run.combined());
        for expected in [
            format!("the repository root {named} that SAFIX_REPO_ROOT names"),
            format!("reached through {named}, which is a symbolic link"),
            format!("resolves to {resolved};"),
            format!("Set SAFIX_REPO_ROOT to {resolved}"),
        ] {
            assert!(
                text.contains(&squeezed(&expected)),
                "{what} lacks {expected:?}:\n{}",
                run.combined()
            );
        }
        assert!(!text.contains("through,"), "{what}:\n{text}");
        assert!(!text.contains("CANARY"), "{what}:\n{text}");
        assert_eq!(state(&fixture), before, "{what} changed the repository");
    }
    let declarations = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    assert!(!declarations.contains("NEW_KEY"), "{declarations}");
}

/// A refusal's text with the whitespace and the graphical frame a wrapped line
/// carries removed, so a path broken across lines still matches.
fn squeezed(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_whitespace() && *character != '│')
        .collect()
}

#[test]
fn a_vault_root_named_through_a_link_is_refused_naming_both_namings() {
    let mut fixture = Fixture::new();
    let vault = fixture.declare_vault();
    fixture.encrypt_to_vault(
        harness::ALICE_FILE,
        &[&fixture.alice.clone()],
        "mail-password: CANARY-in-the-vault\n",
    );
    fixture.vault_git(&["add", "-A"]);
    fixture.vault_git(&["commit", "-q", "-m", "a value"]);
    let link = fixture.work.join("linked-vault");
    std::os::unix::fs::symlink(&vault, &link).unwrap();
    let named = link.to_str().unwrap();
    let resolved = std::fs::canonicalize(&vault).unwrap();
    let resolved = resolved.to_str().unwrap();
    let vault_state = || {
        (
            fixture.vault_git(&["status", "--porcelain", "--ignored"]),
            fixture.vault_git(&["log", "--format=%H"]),
        )
    };
    let before = (vault_state(), state(&fixture));

    fixture
        .run_env(&["list"], None, &[("SAFIX_VAULT_ROOT", resolved)])
        .expect_success("list with the vault named by its resolved path");
    let verbs: [&[&str]; 4] = [
        &["list"],
        &["get", "alice", "mail-password"],
        &["set", "alice", "mail-password"],
        &["check"],
    ];
    for verb in verbs {
        let run = fixture.run_graphical_env(verb, &[("SAFIX_VAULT_ROOT", named)]);
        let what = verb.join(" ");
        assert!(!run.succeeded(), "{what} succeeded:\n{}", run.combined());
        assert_eq!(run.refusal_code(), CODE, "{what}:\n{}", run.combined());
        let text = squeezed(&run.combined());
        for expected in [
            format!("the vault root {named} that SAFIX_VAULT_ROOT names"),
            format!("reached through {named}, which is a symbolic link"),
            format!("resolves to {resolved};"),
            format!("Set SAFIX_VAULT_ROOT to {resolved}"),
        ] {
            assert!(
                text.contains(&squeezed(&expected)),
                "{what} lacks {expected:?}:\n{}",
                run.combined()
            );
        }
        assert!(!text.contains("CANARY"), "{what}:\n{text}");
        assert_eq!(
            (vault_state(), state(&fixture)),
            before,
            "{what} changed a repository"
        );
    }
}

#[test]
fn a_working_directory_named_through_a_link_finds_the_resolved_root() {
    let fixture = declared();
    let link = linked(&fixture);

    let (stored, said) = from(
        &fixture,
        &link,
        &["set", "alice", "api_key"],
        Some("CANARY-set-from-link\n"),
    );
    assert!(stored, "set from the linked directory:\n{said}");
    let (listed, said) = from(&fixture, &link, &["list"], None);
    assert!(listed && said.contains("api_key"), "list:\n{said}");
    let (read, said) = from(&fixture, &link, &["get", "alice", "api_key"], None);
    assert!(read, "get:\n{said}");
    assert_eq!(said.trim_end(), "CANARY-set-from-link");
    assert!(
        fixture.git(&["status", "--porcelain"]).trim().is_empty(),
        "set left the repository uncommitted"
    );
}

#[test]
fn init_from_a_working_directory_named_through_a_link_writes_the_resolved_root() {
    let fixture = Fixture::new();
    fixture.git(&["rm", "-q", ".sops.yaml"]);
    fixture.git(&["commit", "-q", "-m", "nothing declared"]);
    std::fs::write(fixture.repo.join(".env"), "API_KEY=CANARY-init\n").unwrap();
    let link = linked(&fixture);
    let identity = fixture.work.join("age-key.txt");

    let mut command = fixture.command(&["init", "--from", ".env", "--yes"]);
    command
        .current_dir(&link)
        .env_remove("SAFIX_REPO_ROOT")
        .env(NO_NIX.0, NO_NIX.1)
        .env("SAFIX_AGE_KEY_FILE", &identity);
    let output = command.output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "init:\n{said}");
    assert!(!said.contains("CANARY"), "{said}");
    let written = std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap();
    assert!(written.contains("API_KEY = {}"), "{written}");
    assert!(fixture.repo.join(".sops.yaml").exists());
}
