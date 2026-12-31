//! Git must be able to continue with authenticated documents in its index.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod harness;

use harness::{ALICE_FILE, Fixture};
use std::path::Path;

const API: &str = "api-token";
const MAIL: &str = "mail-password";

fn set(f: &Fixture, name: &str, value: &str) {
    f.set("alice", name, value)
        .expect_success("writing a branch");
}

fn git(f: &Fixture, root: &Path, args: &[&str]) -> bool {
    let path = std::env::join_paths(
        std::iter::once(Path::new(harness::safix()).parent().unwrap().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    harness::confined("git")
        .current_dir(root)
        .env("PATH", path)
        .env("HOME", &f.work)
        .env("SOPS_AGE_KEY_FILE", f.work.join("age-key.txt"))
        .args(args)
        .output()
        .unwrap()
        .status
        .success()
}

fn diverge(f: &Fixture, other: &str, base: bool) {
    if base {
        set(f, API, "initial");
    }
    f.git(&["switch", "-c", "incoming"]);
    set(f, other, "remote-edit");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    set(f, API, "local-edit");
}

fn assert_both(f: &Fixture) {
    assert!(f.git(&["ls-files", "-u"]).is_empty());
    assert!(f.value(ALICE_FILE, API) == "local-edit");
    assert!(f.value(ALICE_FILE, MAIL) == "remote-edit");
}

#[test]
fn merge_and_add_add_preserve_independent_edits_without_committing() {
    for base in [true, false] {
        let f = Fixture::new();
        diverge(&f, MAIL, base);
        let before = f.head();
        assert!(!git(&f, &f.repo, &["merge", "incoming"]));
        for args in [&["check"][..], &["get", "alice", API]] {
            let result = f.run(args);
            assert!(!result.succeeded());
            assert!(result.stderr.contains("safix merge"), "{}", result.stderr);
        }
        let result = f
            .run(&["merge"])
            .expect_success("merging independent edits");
        assert!(result.stderr.contains("git merge --continue"));
        assert_eq!(before, f.head());
        assert_both(&f);
    }
}

#[test]
fn rebase_and_cherry_pick_keep_git_stage_meanings() {
    for operation in ["rebase", "cherry-pick"] {
        let f = Fixture::new();
        diverge(&f, API, true);
        assert!(!git(&f, &f.repo, &[operation, "incoming"]));
        let index = f.git(&["ls-files", "-u"]);
        let before = std::fs::read(f.repo.join(ALICE_FILE)).unwrap();
        let refused = f.run(&["merge"]);
        assert!(!refused.succeeded());
        assert!(refused.stderr.contains(API));
        assert!(!refused.stderr.contains("-edit"));
        assert_eq!(f.git(&["ls-files", "-u"]), index);
        assert_eq!(std::fs::read(f.repo.join(ALICE_FILE)).unwrap(), before);
        let result = f.run(&["merge", "--theirs", API]).expect_success(operation);
        assert!(
            result
                .stderr
                .contains(&format!("git {operation} --continue"))
        );
        let expected = if operation == "rebase" {
            "local-edit"
        } else {
            "remote-edit"
        };
        assert!(f.value(ALICE_FILE, API) == expected);
        assert!(f.git(&["ls-files", "-u"]).is_empty());
    }
}

#[test]
fn git_runs_the_opt_in_driver_and_leaves_a_conflict_without_an_identity() {
    for available in [true, false] {
        let f = Fixture::new();
        f.run(&["merge", "--setup"])
            .expect_success("installing driver");
        f.git(&["add", ".gitattributes"]);
        f.git(&["commit", "-m", "enable encrypted merges"]);
        diverge(&f, MAIL, true);
        let ours = std::fs::read(f.repo.join(ALICE_FILE)).unwrap();
        if !available {
            std::fs::remove_file(f.work.join("age-key.txt")).unwrap();
        }
        assert_eq!(git(&f, &f.repo, &["merge", "incoming"]), available);
        if available {
            assert_both(&f);
        } else {
            assert!(!f.git(&["ls-files", "-u"]).is_empty());
            assert_eq!(std::fs::read(f.repo.join(ALICE_FILE)).unwrap(), ours);
        }
    }
}

#[test]
fn deletion_against_an_edit_requires_a_choice() {
    let f = Fixture::new();
    set(&f, API, "initial");
    f.git(&["switch", "-c", "incoming"]);
    f.git(&["rm", ALICE_FILE]);
    f.git(&["commit", "-m", "remove the document"]);
    f.git(&["switch", "-c", "local", "HEAD^"]);
    set(&f, API, "local-edit");
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    assert!(
        f.run(&["merge"])
            .expect_refusal("missing choice")
            .stderr
            .contains(API)
    );
    f.run(&["merge", "--theirs-all"])
        .expect_success("accepting deletion");
    assert!(!f.repo.join(ALICE_FILE).exists());
    assert!(f.git(&["ls-files", "-u"]).is_empty());
}

#[test]
fn an_unconfigured_driver_name_still_allows_a_text_merge() {
    let f = Fixture::new();
    let file = f.repo.join("text");
    let commit = |text| {
        std::fs::write(&file, text).unwrap();
        f.git(&["add", "text"]);
        f.git(&["commit", "-m", "change text"]);
    };
    std::fs::write(f.repo.join(".gitattributes"), "text merge=safix\n").unwrap();
    f.git(&["add", ".gitattributes"]);
    commit("first\ncommon\nlast\n");
    f.git(&["switch", "-c", "incoming"]);
    commit("changed\ncommon\nlast\n");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    commit("first\ncommon\nedited\n");
    assert!(git(&f, &f.repo, &["merge", "incoming"]));
    assert_eq!(
        std::fs::read_to_string(file).unwrap(),
        "changed\ncommon\nedited\n"
    );
}

#[test]
fn rebase_prompt_labels_both_commits_without_revealing_either_value() {
    let f = Fixture::new();
    diverge(&f, API, true);
    assert!(!git(&f, &f.repo, &["rebase", "incoming"]));
    let run = f
        .run_on_terminal(&["merge"], "o\n", &[])
        .expect_success("choosing the upstream edit");
    for rev in ["HEAD", "REBASE_HEAD"] {
        let id = f.git(&["rev-parse", "--short", rev]);
        assert!(run.stderr.contains(id.trim()));
    }
    assert!(!run.stderr.contains("-edit"));
    assert!(f.value(ALICE_FILE, API) == "remote-edit");
}

#[test]
fn vault_conflicts_are_resolved_in_the_storage_repository() {
    let mut f = Fixture::new();
    let vault = f.declare_vault();
    set(&f, API, "initial");
    f.vault_git(&["switch", "-c", "incoming"]);
    set(&f, MAIL, "remote-edit");
    f.vault_git(&["switch", "-c", "local", "HEAD^"]);
    set(&f, API, "local-edit");
    assert!(!git(&f, &vault, &["merge", "incoming"]));
    f.run(&["merge"]).expect_success("merging vault entries");
    assert!(f.vault_git(&["ls-files", "-u"]).is_empty());
    assert!(
        f.run(&["get", "alice", MAIL])
            .expect_success("reading vault")
            .stdout
            .starts_with(b"remote-edit")
    );
}
