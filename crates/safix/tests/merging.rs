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
