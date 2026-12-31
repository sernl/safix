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

// A failing assertion must not print either decrypted value.
#[track_caller]
fn assert_secret(actual: &str, expected: &str) {
    assert!(actual.eq(expected), "unexpected stored value");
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
    assert_eq!(f.git(&["ls-files", "-u"]), "");
    assert_secret(&f.value(ALICE_FILE, API), "local-edit");
    assert_secret(&f.value(ALICE_FILE, MAIL), "remote-edit");
}

#[test]
fn deleted_declaration_does_not_orphan_other_keys() {
    for dispute in [false, true] {
        let mut f = Fixture::new();
        set(&f, API, "initial");
        set(&f, "aliased-secret", "retain");
        let base = f.head();
        f.git(&["switch", "-c", "incoming"]);
        set(&f, MAIL, "mail-edit");
        if dispute {
            set(&f, API, "changed");
        }
        f.git(&["switch", "-c", "local", &base]);
        f.git(&["rm", ALICE_FILE]);
        f.git(&["commit", "-m", "remove retired entries"]);
        set(&f, "aliased-secret", "retain");
        f.seed_holder_of_nothing("alice");
        f.seed_output(MAIL, ALICE_FILE);
        assert!(!git(&f, &f.repo, &["merge", "incoming"]));
        if dispute {
            let refusal = f.run(&["merge"]).expect_refusal("deleted against changed");
            assert!(refusal.stderr.contains(API) && refusal.stderr.contains("no longer declared"));
            f.run(&["merge", "--ours", API])
                .expect_success("keep deletion");
        } else {
            f.run(&["merge"]).expect_success("merge across deletion");
        }
        assert_secret(&f.value(ALICE_FILE, MAIL), "mail-edit");
        assert_secret(&f.value(ALICE_FILE, "custom-key"), "retain");
        assert!(!f.ciphertext_lines(ALICE_FILE).contains_key(API));
    }
}

#[test]
fn driver_leaves_only_the_stamp_to_reconcile() {
    let f = Fixture::new();
    f.run(&["merge", "--setup"])
        .expect_success("install driver");
    f.git(&["add", ".gitattributes"]);
    f.git(&["commit", "-m", "use driver"]);
    set(&f, API, "initial");
    let base = f.head();
    let stamp = "state/safix/definitions/alice/api-token.stamps";
    for (branch, entry, time) in [("incoming", MAIL, 20), ("local", "aliased-secret", 30)] {
        f.git(&["switch", "-c", branch, &base]);
        set(&f, API, "matching");
        set(&f, entry, "different");
        f.stamp("alice", API, time);
        f.git(&["add", stamp]);
        f.git(&["commit", "-m", "date edit"]);
    }
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    assert_eq!(f.git(&["ls-files", "-u", "--", ALICE_FILE]), "");
    assert_ne!(f.git(&["ls-files", "-u", "--", stamp]), "");
    f.run(&["merge"]).expect_success("match the staged entry");
    assert_eq!(f.stamps_of(stamp), Some((30, 30)));
    assert_eq!(f.git(&["ls-files", "-u"]), "");
}

#[test]
fn a_named_choice_overrides_a_one_sided_edit() {
    let f = Fixture::new();
    diverge(&f, MAIL, true);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    f.run(&["merge", "--theirs", API])
        .expect_success("explicitly discard local edit");
    assert_secret(&f.value(ALICE_FILE, API), "initial");
    assert_secret(&f.value(ALICE_FILE, MAIL), "remote-edit");
}

#[test]
fn new_recipients_need_consent_before_staging() {
    let mut f = Fixture::new();
    diverge(&f, MAIL, true);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let before = f.git(&["ls-files", "-u"]);
    let (alice, bob) = (f.alice.clone(), f.bob.clone());
    f.declare_subject("bob", &[&bob]);
    f.set_audience(ALICE_FILE, &["alice", "bob"], &[&alice, &bob]);
    let refusal = f.run(&["merge"]).expect_refusal("new access");
    assert!(refusal.stderr.contains(&bob) && refusal.stderr.contains("bob"));
    assert_eq!(before, f.git(&["ls-files", "-u"]));
    f.run(&["merge", "--accept-recipients"])
        .expect_success("confirmed new recipient");
    assert!(
        std::fs::read_to_string(f.repo.join(ALICE_FILE))
            .unwrap()
            .contains(&bob)
    );
    assert_both(&f);
}

#[test]
fn different_owners_can_answer_the_same_name_independently() {
    let mut f = Fixture::new();
    let name = "wifi-psk";
    f.seed_output(name, ALICE_FILE);
    let base = f.head();
    for branch in ["incoming", "local"] {
        f.git(&["switch", "-c", branch, &base]);
        for owner in ["alice", "bob"] {
            f.set(owner, name, branch)
                .expect_success("write owner's entry");
        }
    }
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    f.run(&["merge", "--ours", name])
        .expect_refusal("ambiguous");
    f.run(&[
        "merge",
        "--ours",
        "alice/wifi-psk",
        "--theirs",
        "bob/wifi-psk",
    ])
    .expect_success("qualified answers");
    assert_secret(&f.value(ALICE_FILE, name), "local");
    assert_secret(&f.value(harness::SHARED_FILE, name), "incoming");
}

#[test]
fn restores_a_missing_parent_from_index_entries() {
    let f = Fixture::new();
    diverge(&f, MAIL, true);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let path = f.repo.join(ALICE_FILE);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(path.parent().unwrap()).unwrap();
    f.run(&["merge"]).expect_success("restore missing parent");
    assert_both(&f);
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
        assert_secret(&f.value(ALICE_FILE, API), expected);
        assert_eq!(f.git(&["ls-files", "-u"]), "");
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
            assert_ne!(f.git(&["ls-files", "-u"]), "");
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
    assert_eq!(f.git(&["ls-files", "-u"]), "");
    assert!(
        !f.repo
            .join("state/safix/definitions/alice/api-token.stamps")
            .exists()
    );
}

#[test]
fn choosing_a_value_overrides_a_clean_but_wrong_timestamp_merge() {
    let f = Fixture::new();
    let stamp = "state/safix/definitions/alice/api-token.stamps";
    let commit_stamp = |seconds| {
        f.stamp("alice", API, seconds);
        f.git(&["add", stamp]);
        f.git(&["commit", "-m", "date this version"]);
    };
    set(&f, API, "initial");
    commit_stamp(10);
    f.git(&["switch", "-c", "incoming"]);
    set(&f, API, "remote-edit");
    commit_stamp(20);
    f.git(&["switch", "-c", "local", "HEAD~2"]);
    set(&f, API, "local-edit");
    commit_stamp(10);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    assert_eq!(f.stamps_of(stamp), Some((20, 20)));
    f.run(&["merge", "--ours", API])
        .expect_success("keep current record");
    assert_eq!(f.stamps_of(stamp), Some((10, 10)));
    assert_secret(&f.value(ALICE_FILE, API), "local-edit");
}

#[test]
fn revert_and_stash_leave_the_operation_to_the_caller() {
    let f = Fixture::new();
    set(&f, API, "initial");
    set(&f, API, "remote-edit");
    set(&f, API, "local-edit");
    assert!(!git(&f, &f.repo, &["revert", "HEAD^"]));
    let run = f
        .run(&["merge", "--theirs-all"])
        .expect_success("take parent");
    assert!(run.stderr.contains("git revert --continue"));
    assert_secret(&f.value(ALICE_FILE, API), "initial");

    let f = Fixture::new();
    set(&f, API, "initial");
    f.git(&["switch", "-c", "source"]);
    set(&f, MAIL, "remote-edit");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    f.git(&["restore", "--source=source", "--", ALICE_FILE]);
    f.git(&["stash", "push"]);
    set(&f, API, "local-edit");
    assert!(!git(&f, &f.repo, &["stash", "pop"]));
    let run = f.run(&["merge"]).expect_success("combine stashed entries");
    assert!(run.stderr.contains("git status"));
    assert_both(&f);
    assert_ne!(f.git(&["stash", "list"]), "");
}

#[test]
fn matching_edits_need_no_answer() {
    let f = Fixture::new();
    set(&f, API, "initial");
    f.git(&["switch", "-c", "incoming"]);
    set(&f, API, "matching");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    set(&f, API, "matching");
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    f.run(&["merge"]).expect_success("same change");
    assert_secret(&f.value(ALICE_FILE, API), "matching");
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
fn a_text_merge_can_leave_readable_metadata_but_an_invalid_mac() {
    let f = Fixture::new();
    set(&f, API, "initial");
    let file = f.repo.join(ALICE_FILE);
    let initial = std::fs::read_to_string(&file).unwrap();
    let mac = |doc: &str| {
        doc.lines()
            .find(|line| line.trim_start().starts_with("mac:"))
            .unwrap()
            .to_owned()
    };
    set(&f, API, "changed");
    let changed = std::fs::read_to_string(&file).unwrap();
    f.git(&["switch", "-c", "incoming"]);
    std::fs::write(&file, changed.replace(&mac(&changed), &mac(&initial))).unwrap();
    f.git(&["add", ALICE_FILE]);
    f.git(&["commit", "-m", "retain an earlier MAC"]);
    f.git(&["switch", "-c", "local", "HEAD^"]);
    std::fs::write(&file, format!("# updated\n{changed}")).unwrap();
    f.git(&["add", ALICE_FILE]);
    f.git(&["commit", "-m", "annotate ciphertext"]);
    assert!(git(&f, &f.repo, &["merge", "incoming"]));
    assert_eq!(f.git(&["ls-files", "-u"]), "");
    let read = f.run(&["get", "alice", API]);
    assert!(!read.succeeded());
    assert_eq!(read.stdout.len(), 0);
    let refused = f.run(&["merge"]).expect_refusal("no stages left");
    assert!(refused.stderr.contains("No unmerged governed files"));
}

#[test]
fn undeclared_conflict_names_cannot_control_the_terminal() {
    let f = Fixture::new();
    let write = |value: &str| {
        f.encrypt_to(
            ALICE_FILE,
            &[&f.alice],
            &format!("\"stale\\u001b[2J\": {value}\n"),
        );
        f.git(&["add", ALICE_FILE]);
        f.git(&["commit", "-qm", "update a retired entry"]);
    };
    write("initial");
    f.git(&["switch", "-c", "incoming"]);
    write("other");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    write("ours");
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let run = f.run_on_terminal(&["merge"], "q\n", &[]);
    assert!(
        run.stderr.contains("stale") && !run.stderr.contains("\x1b[2J"),
        "{:?}",
        run.stderr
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
    assert_secret(&f.value(ALICE_FILE, API), "remote-edit");
}

#[test]
fn vault_conflicts_are_resolved_in_the_storage_repository() {
    let mut f = Fixture::new();
    let vault = f.declare_vault();
    let env = [("SAFIX_VAULT_ROOT", vault.to_str().unwrap())];
    let edit = |name, value| {
        f.run_env(&["set", "alice", name], Some(value), &env)
            .expect_success("vault edit")
    };
    edit(API, "initial");
    f.vault_git(&["switch", "-c", "incoming"]);
    edit(MAIL, "remote-edit");
    f.vault_git(&["switch", "-c", "local", "HEAD^"]);
    edit(API, "local-edit");
    assert!(!git(&f, &vault, &["merge", "incoming"]));
    f.run_env(&["merge"], None, &env)
        .expect_success("merging vault entries");
    assert_eq!(f.vault_git(&["ls-files", "-u"]), "");
    assert!(
        f.run_env(&["get", "alice", MAIL], None, &env)
            .expect_success("reading vault")
            .stdout
            .starts_with(b"remote-edit")
    );
}

#[test]
fn toml_driver_and_manual_resolution_need_only_path_tools() {
    let f = Fixture::new();
    let bin = f.work.join("bin-without-nix");
    std::fs::create_dir(&bin).unwrap();
    for tool in ["git", "sops", "age", "age-keygen"] {
        let executable = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|dir| dir.join(tool))
            .find(|path| path.is_file())
            .unwrap();
        std::os::unix::fs::symlink(executable, bin.join(tool)).unwrap();
    }
    std::os::unix::fs::symlink(harness::safix(), bin.join("safix")).unwrap();
    let env = [
        ("PATH", bin.to_str().unwrap()),
        ("SAFIX_NIX", "/nonexistent/nix"),
    ];
    let run = |args: &[&str], input| f.run_env(args, input, &env).expect_success("without Nix");
    std::fs::write(f.repo.join("safix.toml"),format!(
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n[users.alice]\nrecipient = \"{}\"\n[profiles.default]\nAPI_TOKEN = {{}}\nMAIL_PASSWORD = {{}}\n", f.alice
    )).unwrap();
    f.git(&["add", "safix.toml"]);
    f.git(&["commit", "-m", "declare two entries"]);
    run(&["fix", "--yes"], None);
    run(&["merge", "--setup"], None);
    assert_eq!(
        f.git(&["config", "--local", "--get", "merge.safix.driver"])
            .trim(),
        "safix merge --driver %O %A %B %P"
    );
    f.git(&["add", "-A"]);
    f.git(&["commit", "-m", "register a driver"]);
    let merge = |branch| {
        harness::confined("git")
            .current_dir(&f.repo)
            .env("PATH", &bin)
            .env("HOME", &f.work)
            .env("SOPS_AGE_KEY_FILE", f.work.join("age-key.txt"))
            .args(["merge", branch])
            .output()
            .unwrap()
            .status
            .success()
    };
    let edit = |entry, value| run(&["set", "alice", entry], Some(value));
    edit("api_token", "initial");
    f.git(&["switch", "-c", "independent"]);
    edit("mail_password", "remote-edit");
    f.git(&["switch", "-c", "local", "HEAD^"]);
    edit("api_token", "local-edit");
    assert!(merge("independent"));
    assert!(
        run(&["get", "alice", "mail_password"], None)
            .stdout
            .starts_with(b"remote-edit")
    );
    f.git(&["switch", "-c", "disputed"]);
    edit("api_token", "remote-edit");
    let unrelated = |branch| {
        std::fs::write(f.repo.join("Cargo.toml"), branch).unwrap();
        f.git(&["add", "Cargo.toml"]);
        f.git(&["commit", "-m", "independent metadata"]);
    };
    unrelated("incoming");
    f.git(&["switch", "local"]);
    edit("api_token", "further-edit");
    unrelated("local");
    assert!(!merge("disputed"));
    run(&["merge", "--theirs", "api_token"], None);
    assert_ne!(f.git(&["ls-files", "-u", "--", "Cargo.toml"]), "");
    assert!(
        run(&["get", "alice", "api_token"], None)
            .stdout
            .starts_with(b"remote-edit")
    );
}

#[test]
fn interrupted_decryption_leaves_no_candidates_or_staged_paths() {
    let f = Fixture::new();
    diverge(&f, MAIL, true);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let before = f.git(&["ls-files", "-u"]);
    let pending = || {
        std::fs::read_dir(&f.repo).unwrap().flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".safix-merge-")
        })
    };
    let interrupted = f.interrupt_when(
        &|_| pending(),
        rustix::process::Signal::INT,
        harness::Addressee::Group,
        &["merge"],
        "",
        &[],
    );
    assert_eq!(interrupted.code, Some(130));
    assert!(!pending());
    assert_eq!(f.git(&["ls-files", "-u"]), before);
}

#[test]
fn generated_private_and_public_keys_move_together() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut f = Fixture::new();
    let public = "public/safix/paired-pub";
    f.seed_generator("paired", ALICE_FILE, &["paired-pub"], &serde_json::json!({
        "script": "head -c 24 /dev/urandom | base64 > \"$out/paired\"; sha256sum < \"$out/paired\" > \"$out/paired-pub\"",
        "network": false, "runtimeInputs": ["coreutils"], "prompts": {}, "dependencies": [],
        "files": { "paired-pub": { "secret": false } }, "share": false, "validation": null, "description": null,
    }));
    f.seed_public_output("paired-pub", public);
    let generate = || {
        f.run(&["generate", "alice", "paired"])
            .expect_success("minting a pair")
    };
    f.git(&["switch", "-c", "incoming"]);
    generate();
    let pair = (f.value(ALICE_FILE, "paired"), f.public_value(public));
    f.git(&["switch", "-c", "local", "HEAD^"]);
    generate();
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    f.run(&["merge", "--ours", "paired", "--theirs", "paired-pub"])
        .expect_refusal("splitting a pair");
    f.run(&["merge", "--theirs", "paired"])
        .expect_success("take a pair");
    assert_secret(&f.value(ALICE_FILE, "paired"), &pair.0);
    assert_secret(&f.public_value(public), &pair.1);
    assert_eq!(f.git(&["ls-files", "-u"]), "");
}

#[test]
fn conflicting_declarations_block_decryption_and_policy_is_regenerated() {
    let f = Fixture::new();
    f.seed_declarations();
    diverge(&f, MAIL, true);
    let policy = std::fs::read(f.repo.join(".sops.yaml")).unwrap();
    for branch in ["local", "incoming"] {
        f.git(&["switch", branch]);
        std::fs::write(f.repo.join("policy.nix"), format!("# {branch}\n")).unwrap();
        std::fs::write(f.repo.join(".sops.yaml"), format!("# {branch}\n")).unwrap();
        f.git(&["add", "policy.nix", ".sops.yaml"]);
        f.git(&["commit", "-m", "change policy"]);
    }
    f.git(&["switch", "local"]);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let refused = f
        .run(&["merge"])
        .expect_refusal("resolve declarations first");
    assert!(refused.stderr.contains("declarations first"));
    assert!(refused.stderr.contains("policy.nix"));
    f.git(&["checkout", "--ours", "policy.nix"]);
    f.git(&["add", "policy.nix"]);
    f.run(&["merge"]).expect_success("regenerate policy");
    assert_eq!(std::fs::read(f.repo.join(".sops.yaml")).unwrap(), policy);
    assert_both(&f);
}

#[test]
fn a_driver_may_not_grant_access_from_either_incoming_file_or_policy() {
    let f = Fixture::new();
    f.run(&["merge", "--setup"])
        .expect_success("installing driver");
    f.git(&["add", ".gitattributes"]);
    f.git(&["commit", "-m", "enable driver"]);
    diverge(&f, MAIL, true);
    f.git(&["switch", "incoming"]);
    std::fs::write(
        f.repo.join(".sops.yaml"),
        format!("creation_rules:\n  - age: {},{}\n", f.alice, f.bob),
    )
    .unwrap();
    f.updatekeys(ALICE_FILE);
    f.git(&["add", ".sops.yaml", ALICE_FILE]);
    f.git(&["commit", "-m", "broaden the other branch"]);
    f.git(&["switch", "local"]);
    let ours = std::fs::read(f.repo.join(ALICE_FILE)).unwrap();
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    assert_eq!(ours, std::fs::read(f.repo.join(ALICE_FILE)).unwrap());
    f.run(&["merge"]).expect_success("declared audience only");
    assert_both(&f);
    assert!(
        !std::fs::read_to_string(f.repo.join(ALICE_FILE))
            .unwrap()
            .contains(&f.bob)
    );
}

#[test]
fn revoked_access_requires_narrow_declarations_and_a_fresh_encryption() {
    let mut f = Fixture::new();
    set(&f, API, "initial");
    let narrow = std::fs::read(f.repo.join(".sops.yaml")).unwrap();
    std::fs::write(
        f.repo.join(".sops.yaml"),
        format!("creation_rules:\n  - age: {},{}\n", f.alice, f.bob),
    )
    .unwrap();
    f.updatekeys(ALICE_FILE);
    std::fs::write(f.repo.join(".sops.yaml"), narrow).unwrap();
    f.git(&["add", ALICE_FILE]);
    f.git(&["commit", "-m", "share the document"]);
    f.git(&["switch", "-c", "incoming"]);
    f.updatekeys(ALICE_FILE);
    f.git(&["add", ALICE_FILE]);
    f.git(&["commit", "-m", "remove recipient"]);
    f.git(&["switch", "-c", "local", "HEAD^"]);
    let (alice, bob) = (f.alice.clone(), f.bob.clone());
    f.set_audience(ALICE_FILE, &["alice", "bob"], &[&alice, &bob]);
    std::fs::write(
        f.repo.join(".sops.yaml"),
        format!("creation_rules:\n  - age: {},{}\n", f.alice, f.bob),
    )
    .unwrap();
    f.git(&["add", ".sops.yaml"]);
    f.git(&["commit", "-m", "keep both recipients"]);
    set(&f, MAIL, "new");
    let before = f.ciphertext_lines(ALICE_FILE);
    assert!(!git(&f, &f.repo, &["merge", "incoming"]));
    let refusal = f.run(&["merge"]).expect_refusal("recipient removed");
    assert!(refusal.stderr.contains("removed"));
    f.set_audience(ALICE_FILE, &["alice"], &[&alice]);
    f.run(&["merge"]).expect_success("narrowed declarations");
    assert_secret(&f.value(ALICE_FILE, MAIL), "new");
    assert!(
        !std::fs::read_to_string(f.repo.join(ALICE_FILE))
            .unwrap()
            .contains(&bob)
    );
    assert_ne!(before.get(API), f.ciphertext_lines(ALICE_FILE).get(API));
}

#[test]
fn raw_age_records_describe_but_never_grant_access() {
    for records in [false, true] {
        let mut f = Fixture::new();
        f.seed_declarations();
        f.seed_holder_of_nothing("alice");
        f.seed_holder_of_nothing("bob");
        let file = f.place_raw_age("alice", "document");
        let record = "state/safix/definitions/alice/document.audience";
        let alice = f.alice.clone();
        let (removed, identity) = f.new_identity("removed");
        f.set_raw_age_audience(&file, &["alice", "other"], &[&alice, &removed]);
        f.run(&["merge", "--setup"])
            .expect_success("install driver");
        f.git(&["add", ".gitattributes"]);
        f.git(&["commit", "-m", "configure driver"]);
        set(&f, "document", "initial");
        assert!(!f.repo.join(record).exists());
        let check = f.run(&["check"]);
        assert_eq!(check.code, Some(1));
        check.says(&format!("Recipient roster cannot be audited: {file}"));
        let base = f.head();
        let stamp = |f: &Fixture| {
            if records {
                f.run(&["fix", "--yes"]).expect_success("record audience");
                f.git(&["add", "-A"]);
                f.git(&["commit", "-m", "record raw age audience"]);
            }
        };
        f.git(&["switch", "-c", "incoming"]);
        set(&f, "document", "incoming-edit");
        stamp(&f);
        let opens = |f: &Fixture| {
            harness::confined("age")
                .args(["--decrypt", "-i"])
                .arg(&identity)
                .arg(f.repo.join(&file))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(opens(&f));
        f.git(&["switch", "-c", "local", &base]);
        f.set_raw_age_audience(&file, &["alice"], &[&alice]);
        set(&f, "document", "local-edit");
        stamp(&f);
        assert!(!git(&f, &f.repo, &["merge", "incoming"]));
        assert!(!opens(&f));
        let resolved = f
            .run(&["merge", "--theirs-all"])
            .expect_success("take incoming value");
        assert!(resolved.stderr.contains(&alice));
        if records {
            assert!(resolved.stderr.contains("(ours): same audience"));
            assert!(resolved.stderr.contains("(theirs): a different audience"));
        } else {
            assert_eq!(resolved.stderr.matches("no usable record").count(), 2);
        }
        assert_eq!(f.git(&["ls-files", "-u"]), "");
        assert_eq!(f.repo.join(record).exists(), records);
        assert!(!opens(&f));
        assert!(
            f.run(&["get", "alice", "document"])
                .expect_success("read merged value")
                .stdout
                .starts_with(b"incoming-edit")
        );
    }
}

#[test]
fn whole_files_and_nested_text_keys_round_trip() {
    for (format, key) in [
        ("age", ""),
        ("binary", ""),
        ("yaml", "nested/key"),
        ("json", "nested/key"),
        ("ini", "section/key"),
        ("dotenv", "KEY"),
    ] {
        let mut f = Fixture::new();
        let file = format!("secrets/safix/users/alice/document.{format}");
        let alice = f.alice.clone();
        if format == "age" {
            f.place_raw_age("alice", "document");
            f.set_raw_age_audience(&file, &["alice"], &[&alice]);
        } else {
            f.seed_vault_placement("alice","document",serde_json::json!({
                "file": file, "format":format,"key":key,"origin":"private","owner":"alice","shared":false,
                "generator":null,"public":null,"definitionRecord":"state/safix/definitions/alice/document",
                "stampRecord":"state/safix/definitions/alice/document.stamps",
                "logicalFile":null,"logicalKey":null,"logicalPublic":null,"logicalRecord":null,
                "logicalStamp":null,"rotation":null,
            }));
            f.set_audience(&file, &["alice"], &[&alice]);
        }
        set(&f, "document", "initial");
        f.git(&["switch", "-c", "incoming"]);
        set(&f, "document", "remote-edit");
        f.git(&["switch", "-c", "local", "HEAD^"]);
        set(&f, "document", "local-edit");
        assert!(!git(&f, &f.repo, &["merge", "incoming"]));
        f.run(&["merge", "--theirs-all"]).expect_success(format);
        assert!(
            f.run(&["get", "alice", "document"])
                .expect_success(format)
                .stdout
                .starts_with(b"remote-edit")
        );
    }
}
