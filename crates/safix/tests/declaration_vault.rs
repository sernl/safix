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

#[test]
fn add_restores_the_vault_when_the_outer_commit_fails() {
    let f = configured(true);
    let args = ["add", "alice", "private_label", "--type", "hex"];
    let before = (f.head(), vault_head(&f));
    let hook = f.repo.join(".git/hooks/pre-commit");
    fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    run(&f, &args, None).expect_refusal("outer commit refused");
    assert_eq!((f.head(), vault_head(&f)), before);
    assert_eq!(f.status(), "");
    assert_eq!(f.git(&["-C", "vault", "status", "--porcelain"]), "");
    fs::remove_file(hook).unwrap();
    run(&f, &args, None).expect_success("add a generated vault secret");
    assert_ne!(vault_head(&f), before.1);
    assert_eq!(f.git(&["rev-parse", "HEAD:vault"]), vault_head(&f));
    let log = f.git(&["-C", "vault", "log", "-1", "--format=%B", "--name-only"]);
    assert!(!log.contains("private_label"));
    run(&f, &["get", "alice", "private_label"], None).expect_success("read back");
}

#[test]
fn removal_publishes_the_vault_pointer_and_keeps_names_opaque() -> std::io::Result<()> {
    let f = configured(true);
    let path = f.repo.join("safix.toml");
    let text = fs::read_to_string(&path)?
        .replace(
            "[vault]",
            &format!("[users.bob]\nrecipient='{}'\n[vault]", f.bob),
        )
        .replace(
            "HIDDEN_LABEL = {}",
            "HIDDEN_LABEL = { held_by='alice', shared_with=['bob'] }",
        )
        .replace(
            "MINTED_LABEL = { type = \"password\", generate = true }",
            "",
        );
    fs::write(path, text)?;
    f.git(&["commit", "-qam", "share label"]);
    run(&f, &["fix", "--yes"], None).expect_success("policy");
    f.git(&["add", ".sops.yaml"]);
    f.git(&["commit", "-qm", "policy"]);
    run(&f, &["set", "alice", "hidden_label"], Some("before")).expect_success("set");
    let head = f.head();
    let vault = vault_head(&f);
    run(&f, &["removeuser", "bob", "--yes"], None).expect_success("remove");
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), head);
    assert_eq!(f.git(&["-C", "vault", "rev-parse", "HEAD^"]), vault);
    assert_eq!(f.git(&["rev-parse", "HEAD:vault"]), vault_head(&f));
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    let record = f.git(&["show", "HEAD:.safix/exposures.json"]);
    assert!(!record.contains("hidden_label"));
    run(&f, &["check"], None)
        .expect_refusal("exposed")
        .says("hidden_label");
    run(&f, &["set", "alice", "hidden_label"], Some("after")).expect_success("replace");
    run(&f, &["check"], None).expect_success("replaced");
    Ok(())
}

fn exercise(submodule: bool) {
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
fn service_rotation_recovers_the_opaque_vault_pointer() {
    if !harness::envelope_or_skip() {
        return;
    }
    for submodule in [false, true] {
        recover_opaque_pointer(submodule);
    }
}

fn recover_opaque_pointer(submodule: bool) {
    let f = configured(submodule);
    f.run(&["fix", "--yes"]).expect_success("create policy");
    f.run_env(&["set", "alice", "hidden_label"], Some("original"), &[])
        .expect_success("seed");
    let file = f.repo.join("safix.toml");
    let edit = fs::read_to_string(&file).unwrap().replace("HIDDEN_LABEL = {}",r#"HIDDEN_LABEL = { type = "hex", generate.service = {verify = "exit 1", change = "exit 1"} }"#);
    fs::write(file, edit).unwrap();
    f.git(&["commit", "-qam", "enable service rotation"]);
    let before = vault_head(&f);
    let lock = f.repo.join(".git/index.lock");
    if submodule {
        fs::write(&lock, "held").unwrap();
    }
    let rotate = &["rotate", "alice", "hidden_label"];
    f.run(rotate).expect_refusal("cannot advance vault pointer");
    let pending = vault_head(&f);
    assert_ne!(pending, before);
    let files = f.git(&["-C", "vault", "ls-files"]);
    assert!(files.contains(".safix-rotation") && !files.contains("hidden_label"));
    if submodule {
        fs::remove_file(lock).unwrap();
        f.git(&[
            "commit",
            "--allow-empty",
            "-qm",
            "unrelated declaration change",
        ]);
    }
    f.run(rotate)
        .expect_refusal("service unreachable")
        .says("Unknown service state");
    assert_eq!(vault_head(&f), pending);
    if submodule {
        assert_eq!(f.git(&["rev-parse", "HEAD:vault"]), pending);
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
    let saved = f
        .run(&["get", "--pending", "alice", "hidden_label"])
        .expect_success("opaque pending credential");
    assert!(!saved.stdout.is_empty() && saved.stdout != b"original");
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

fn merge_fixture(submodule: bool) -> Fixture {
    let f = configured(submodule);
    f.git(&["-C", "vault", "config", "user.name", "fixture"]);
    f.git(&["-C", "vault", "config", "user.email", "test@example.com"]);
    let path = f.repo.join("safix.toml");
    let declarations = fs::read_to_string(&path).unwrap().replace(
        "MINTED_LABEL = { type = \"password\", generate = true }",
        "SECOND_LABEL = {}",
    );
    fs::write(path, declarations).unwrap();
    run(&f, &["fix", "--yes"], None).expect_success("create policy");
    f.git(&["add", ".sops.yaml", "safix.toml"]);
    f.git(&["commit", "-qm", "record policy"]);
    run(&f, &["set", "alice", "hidden_label"], Some("initial")).expect_success("base");
    run(&f, &["set", "alice", "second_label"], Some("other")).expect_success("second base entry");
    f
}

fn branches(submodule: bool, same: bool) -> Fixture {
    let f = merge_fixture(submodule);
    let base = f.head();
    f.git(&["switch", "-c", "incoming"]);
    f.git(&["-C", "vault", "switch", "-c", "incoming"]);
    let name = if same { "hidden_label" } else { "second_label" };
    run(&f, &["set", "alice", name], Some("remote-edit")).expect_success("incoming");
    f.git(&["switch", "-c", "local", &base]);
    f.git(&["-C", "vault", "switch", "-c", "local", "HEAD^"]);
    run(&f, &["set", "alice", "hidden_label"], Some("local-edit")).expect_success("local");
    f
}

fn conflict(f: &Fixture, repo: &str) {
    let result = harness::confined("git")
        .current_dir(f.repo.join(repo))
        .env("HOME", &f.work)
        .args(["merge", "incoming"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_ne!(f.git(&["-C", repo, "ls-files", "-u"]), "");
}

fn invoke(f: &Fixture, args: &[&str], success: bool) -> String {
    let result = f
        .command(args)
        .env_remove("SAFIX_REPO_ROOT")
        .env_remove("SAFIX_VAULT_ROOT")
        .env("SAFIX_NIX", "nix")
        .env("PATH", f.work.join("bin-without-nix"))
        .output()
        .unwrap();
    let message = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.success(), success, "{message}");
    message
}

fn assert_value(f: &Fixture, name: &str, expected: &str) {
    let value = run(f, &["get", "alice", name], None).expect_success("read selected entry");
    assert!(
        value.stdout.trim_ascii_end().eq(expected.as_bytes()),
        "unexpected vault value"
    );
}

fn host_sees_opaque_names(f: &Fixture) {
    let history = f
        .git(&[
            "-C",
            "vault",
            "log",
            "--all",
            "-p",
            "--format=%B",
            "--full-history",
        ])
        .to_ascii_lowercase();
    let names = ["hidden_label", "second_label", "minted_label"];
    assert!(!names.iter().any(|name| history.contains(name)));
    for path in f.git(&["-C", "vault", "ls-files"]).lines() {
        let text = fs::read_to_string(f.repo.join("vault").join(path))
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            !names
                .iter()
                .any(|name| path.to_ascii_lowercase().contains(name) || text.contains(name))
        );
    }
}

#[test]
fn resolve_the_vault_index_from_the_declaration_checkout() {
    for submodule in [false, true] {
        let f = branches(submodule, false);
        conflict(&f, "vault");
        let outer = f.head();
        let ours = vault_head(&f);
        let result = invoke(&f, &["merge"], true);
        assert!(result.contains("merge --continue"));
        assert_eq!(result.contains("git add"), submodule, "{result}");
        assert_eq!(f.head(), outer);
        assert_eq!(vault_head(&f), ours);
        assert_eq!(f.git(&["-C", "vault", "ls-files", "-u"]), "");
        assert_value(&f, "hidden_label", "local-edit");
        assert_value(&f, "second_label", "remote-edit");
        let pending = invoke(&f, &["check"], false);
        assert!(pending.contains("merge --continue"), "{pending}");
        f.git(&["-C", "vault", "commit", "--no-edit"]);
        if submodule {
            let reminder = invoke(&f, &["check"], false);
            assert!(reminder.contains("git add"), "{reminder}");
            f.git(&["add", "vault"]);
            f.git(&["commit", "-qm", "record merged vault"]);
        }
        invoke(&f, &["check"], true);
        host_sees_opaque_names(&f);
    }
}

#[test]
fn setup_is_local_to_the_storage_checkout() {
    for submodule in [false, true] {
        let f = merge_fixture(submodule);
        invoke(&f, &["merge", "--setup"], true);
        assert!(!f.repo.join(".gitattributes").exists());
        assert!(
            !f.git(&["config", "--local", "--list"])
                .contains("merge.safix.")
        );
        assert!(
            f.git(&["-C", "vault", "config", "--local", "merge.safix.driver"])
                .contains("--driver")
        );
        f.git(&["-C", "vault", "add", ".gitattributes"]);
        f.git(&["-C", "vault", "commit", "-qm", "configure merges"]);
        host_sees_opaque_names(&f);
    }
}

#[test]
fn merging_a_gitlink_preserves_both_parents_and_leaves_recording_to_git() {
    for same in [false, true] {
        let f = branches(true, same);
        conflict(&f, ".");
        let pointer = f.git(&["ls-files", "-u"]);
        let ours = vault_head(&f);
        let theirs = f.git(&["rev-parse", ":3:vault"]);
        let before = invoke(&f, &["check"], false);
        assert!(before.contains("safix merge"), "{before}");
        if same {
            let refusal = invoke(&f, &["merge"], false);
            assert!(refusal.contains("hidden_label"), "{refusal}");
        }
        let args: &[&str] = if same {
            &["merge", "--theirs", "hidden_label"]
        } else {
            &["merge"]
        };
        let result = invoke(&f, args, true);
        assert!(
            result.contains("merge --continue") && result.contains("git add"),
            "{result}"
        );
        assert_eq!(f.git(&["ls-files", "-u"]), pointer);
        assert_eq!(vault_head(&f), ours);
        assert_eq!(f.git(&["-C", "vault", "rev-parse", "MERGE_HEAD"]), theirs);
        assert_eq!(f.git(&["-C", "vault", "ls-files", "-u"]), "");
        let pending = invoke(&f, &["check"], false);
        assert!(pending.contains("merge --continue"), "{pending}");
        f.git(&["-C", "vault", "commit", "--no-edit"]);
        assert_eq!(f.git(&["-C", "vault", "rev-parse", "HEAD^2"]), theirs);
        let reminder = invoke(&f, &["check"], false);
        assert!(reminder.contains("git add"), "{reminder}");
        f.git(&["add", "--", "vault"]);
        let staged = invoke(&f, &["check"], false);
        assert!(staged.contains("commit"), "{staged}");
        f.git(&["commit", "--no-edit"]);
        invoke(&f, &["check"], true);
        if same {
            assert_value(&f, "hidden_label", "remote-edit");
        } else {
            assert_value(&f, "hidden_label", "local-edit");
            assert_value(&f, "second_label", "remote-edit");
        }
        host_sees_opaque_names(&f);
    }
}

#[test]
fn unfetched_gitlink_leaves_both_checkouts_alone() {
    let f = branches(true, false);
    let absent = "1".repeat(f.head().len());
    f.git(&["switch", "incoming"]);
    f.git(&[
        "update-index",
        "--cacheinfo",
        &format!("160000,{absent},vault"),
    ]);
    f.git(&["commit", "-qm", "record remote revision"]);
    f.git(&["switch", "local"]);
    conflict(&f, ".");
    let before = f.git(&["ls-files", "-u"]);
    let head = vault_head(&f);
    let message = invoke(&f, &["merge"], false);
    assert!(
        message.contains("fetch origin") && message.contains(&absent),
        "{message}"
    );
    assert_eq!(f.git(&["ls-files", "-u"]), before);
    assert_eq!(vault_head(&f), head);
    assert_eq!(f.git(&["-C", "vault", "status", "--porcelain"]), "");
    assert!(!f.repo.join(".git/modules/vault/MERGE_HEAD").exists());
}

#[test]
fn a_dirty_vault_is_not_merged_into_a_gitlink_resolution() {
    let f = branches(true, false);
    conflict(&f, ".");
    let before = f.git(&["ls-files", "-u"]);
    fs::write(f.repo.join("vault/local"), "unrelated").unwrap();
    f.git(&["-C", "vault", "add", "local"]);
    let message = invoke(&f, &["merge"], false);
    assert!(message.contains("clean"), "{message}");
    assert_eq!(f.git(&["ls-files", "-u"]), before);
    assert_eq!(
        f.git(&["-C", "vault", "diff", "--cached", "--name-only"]),
        "local"
    );
    assert!(!f.repo.join(".git/modules/vault/MERGE_HEAD").exists());
}

#[test]
fn independent_vault_files_need_only_the_two_git_steps() {
    let f = merge_fixture(true);
    let base = f.head();
    for (branch, path) in [("incoming", "one"), ("local", "two")] {
        f.git(&["switch", "-c", branch, &base]);
        let revision = f.git(&["rev-parse", "HEAD:vault"]);
        f.git(&["-C", "vault", "switch", "-c", branch, &revision]);
        fs::write(f.repo.join("vault").join(path), "public").unwrap();
        f.git(&["-C", "vault", "add", path]);
        f.git(&["-C", "vault", "commit", "-qm", "add public file"]);
        f.git(&["add", "vault"]);
        f.git(&["commit", "-qm", "record revision"]);
    }
    conflict(&f, ".");
    let next = invoke(&f, &["merge"], true);
    assert!(
        next.contains("merge --continue") && next.contains("git add"),
        "{next}"
    );
    assert_eq!(
        f.git(&["-C", "vault", "diff", "--cached", "--name-only"]),
        "one"
    );
    assert_eq!(
        f.git(&["-C", "vault", "rev-parse", "MERGE_HEAD"]),
        f.git(&["rev-parse", ":3:vault"])
    );
}
