//! The writable vault is a checkout below the declaration repository.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod harness;

use harness::{Fixture, Run};
use std::{fs, os::unix::fs::symlink};

fn configured(submodule: bool) -> Fixture {
    let f = Fixture::new();
    let bin = f.work.join("bin-without-nix");
    fs::create_dir(&bin).unwrap();
    for name in [
        "git",
        "sops",
        "age",
        "age-keygen",
        "sh",
        "openssl",
        "bwrap",
        "sandbox-exec",
        "mktemp",
        "chmod",
        "rm",
        "cat",
        "mkdir",
        "cp",
        "env",
        "id",
        "ps",
        "find",
        "stat",
    ] {
        if let Some(source) = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
        {
            symlink(source, bin.join(name)).unwrap();
        }
    }
    let origin = f.work.join("origin");
    let origin = origin.to_str().unwrap();
    f.git(&["init", "-q", origin]);
    fs::write(f.work.join("origin/.gitignore"), ".sops-vault-rules.yaml\n").unwrap();
    f.git(&["-C", origin, "add", ".gitignore"]);
    f.git(&[
        "-C",
        origin,
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "initialize",
    ]);
    if submodule {
        f.git(&[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            origin,
            "vault",
        ]);
    } else {
        f.git(&["clone", "-q", origin, "vault"]);
    }
    fs::write(
        f.repo.join("safix.toml"),
        format!(
            r#"[project]
name = "fixture"
revision = "1.0"
[users.alice]
recipient = "{}"
[vault]
root = "vault"
naming_key = "{}"
[profiles.default]
HIDDEN_LABEL = {{}}
MINTED_LABEL = {{ type = "password", generate = true }}
"#,
            f.alice,
            "a".repeat(64)
        ),
    )
    .unwrap();
    f.git(&["add", "safix.toml"]);
    f.git(&["commit", "-qm", "declare a vault"]);
    f
}

fn run(f: &Fixture, args: &[&str], stdin: Option<&str>) -> Run {
    let bin = f.work.join("bin-without-nix");
    let edit = f.work.join("editor");
    fs::write(&edit, "printf edited > \"$1\"\n").unwrap();
    f.run_env(
        args,
        stdin,
        &[
            ("PATH", bin.to_str().unwrap()),
            ("SAFIX_NIX", "nix"),
            ("SAFIX_ERROR_FORMAT", "graphical"),
            ("EDITOR", &format!("/bin/sh {}", edit.display())),
        ],
    )
}

fn diagnostic(run: &Run) -> String {
    run.stderr
        .split_whitespace()
        .filter(|word| *word != "│")
        .collect::<Vec<_>>()
        .join(" ")
}

fn vault_head(f: &Fixture) -> String {
    f.git(&["-C", "vault", "rev-parse", "HEAD"])
}

fn exercise(submodule: bool) {
    if !harness::envelope_or_skip() {
        return;
    }
    let f = configured(submodule);
    run(&f, &["fix", "--yes"], None).expect_success("create policy");
    f.git(&["add", ".sops.yaml"]);
    f.git(&["commit", "-qm", "record policy"]);
    fs::write(f.repo.join("unrelated"), "staged").unwrap();
    f.git(&["add", "unrelated"]);
    let outer = f.head();
    for (args, stdin) in [
        (&["set", "alice", "hidden_label"][..], Some("sample")),
        (&["edit", "alice", "hidden_label"], None),
        (&["generate", "alice", "minted_label"], None),
    ] {
        let before = vault_head(&f);
        let result = run(&f, args, stdin).expect_success("write a vault entry");
        assert_ne!(vault_head(&f), before);
        if submodule {
            assert_eq!(f.git(&["rev-parse", "HEAD:vault"]), vault_head(&f));
        } else {
            assert_eq!(f.head(), outer);
            assert_eq!(result.combined().matches("does not record").count(), 1);
        }
        assert_eq!(f.git(&["diff", "--cached", "--name-only"]), "unrelated");
    }
    run(&f, &["check"], None).expect_success("check recorded vault");
    let names = f.git(&["-C", "vault", "log", "--all", "--format=%B", "--name-only"]);
    for name in ["hidden_label", "minted_label"] {
        assert!(!names.to_lowercase().contains(name));
        for path in f.git(&["-C", "vault", "ls-files"]).lines() {
            let text = fs::read_to_string(f.repo.join("vault").join(path)).unwrap();
            assert!(!text.to_lowercase().contains(name));
        }
    }
    let orphan = format!("state/{}", "f".repeat(64));
    let file = f.repo.join("vault").join(&orphan);
    fs::write(&file, "orphan").unwrap();
    f.git(&["-C", "vault", "add", &orphan]);
    f.git(&[
        "-C",
        "vault",
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "orphan",
    ]);
    if submodule {
        let drift = run(&f, &["check", "--json"], None);
        assert!(
            drift.combined().contains("vault_commit_differs"),
            "{}",
            drift.combined()
        );
    }
    run(&f, &["prune", "--yes"], None).expect_success("prune generated orphans");
    assert!(!file.exists());
    run(&f, &["check"], None).expect_success("check after prune");
}

#[test]
fn nested_clone() {
    exercise(false);
}
#[test]
fn submodule() {
    exercise(true);
}

#[test]
fn unavailable_and_linked_roots() {
    for submodule in [false, true] {
        let f = configured(submodule);
        let path = f.repo.join("vault");
        let outside = f.work.join("outside");
        fs::rename(&path, &outside).unwrap();
        for empty in [false, true] {
            if empty {
                fs::create_dir(&path).unwrap();
            }
            let refusal = run(&f, &["check"], None);
            assert_eq!(refusal.refusal_code(), "vault_unfetched");
            let command = if submodule {
                "git submodule update --init"
            } else {
                "git clone"
            };
            assert!(diagnostic(&refusal).contains(command), "{}", refusal.stderr);
        }
        fs::remove_dir(&path).unwrap();
        symlink(outside, path).unwrap();
        assert_eq!(
            run(&f, &["check"], None).refusal_code(),
            "storage_path_unwalkable"
        );
    }
}

#[test]
fn a_failed_gitlink_update_names_the_remaining_commit() {
    let f = configured(true);
    run(&f, &["fix", "--yes"], None).expect_success("create policy");
    let before = vault_head(&f);
    let lock = f.repo.join(".git/index.lock");
    fs::write(lock, "held").unwrap();
    let refused = run(&f, &["set", "alice", "hidden_label"], Some("sample"));
    assert_ne!(before, vault_head(&f));
    assert_eq!(refused.refusal_code(), "vault_record_failed");
    assert!(
        diagnostic(&refused).contains("git commit"),
        "{}",
        refused.stderr
    );
    assert!(refused.combined().contains(&vault_head(&f)));
}

#[test]
fn an_unborn_vault_is_not_a_populated_clone() {
    let f = configured(false);
    fs::rename(f.repo.join("vault"), f.work.join("outside")).unwrap();
    f.git(&["init", "-q", "vault"]);
    assert_eq!(run(&f, &["check"], None).refusal_code(), "vault_unfetched");
}

#[test]
fn a_failed_vault_commit_does_not_advance_the_outer_repository() {
    let f = configured(true);
    run(&f, &["fix", "--yes"], None).expect_success("create policy");
    let outer = f.head();
    let before = vault_head(&f);
    let gitdir = f.git(&["-C", "vault", "rev-parse", "--absolute-git-dir"]);
    fs::write(std::path::Path::new(&gitdir).join("HEAD.lock"), "busy").unwrap();
    let failed = run(&f, &["set", "alice", "hidden_label"], Some("sample"));
    assert_eq!(failed.refusal_code(), "vault_commit_failed");
    let message = diagnostic(&failed);
    assert!(
        message.contains("No declaration commit was attempted"),
        "{message}"
    );
    assert!(message.contains("git -C 'vault' status"), "{message}");
    assert_eq!(f.head(), outer);
    assert_eq!(vault_head(&f), before);
    assert_eq!(f.git(&["rev-parse", "HEAD:vault"]), before);
}
