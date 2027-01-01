//! Signed projects exercise the CLI with throwaway SSH and age identities.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#[path = "signing/declarations.rs"]
mod declarations;
mod harness;
use harness::{Fixture, Run};
use std::{fmt::Write as _, fs, process::Command};

struct Project {
    fixture: Fixture,
    key: String,
}
impl Project {
    fn new() -> Self {
        Self::with_entries("")
    }
    fn with_entries(entries: &str) -> Self {
        let fixture = Fixture::new();
        let (key, public) = fixture.signing_key("signer");
        fs::write(
            fixture.repo.join("safix.toml"),
            format!(
                r#"[project]
name = "demo"
revision = "1.0"
[users.alice]
recipient = "{}"
signing_key = "{}"
[signing]
required = true
[profiles.default]
API_TOKEN = {{ description = "token", held_by = "alice" }}
{entries}
[pass]
store = "{}"
[pass.mappings.api]
mode = "safix-to-pass"
safix = {{ user = "alice", name = "api_token" }}
pass = {{ path = "alice/api" }}
"#,
                fixture.alice,
                public.trim(),
                fixture.pass_store().display()
            ),
        )
        .unwrap();
        fixture.pass_store_exists();
        fixture.git(&["add", "-A"]);
        fixture.git(&["commit", "-qm", "declare signing"]);
        let project = Self {
            fixture,
            key: key.display().to_string(),
        };
        project
            .run(&["sign", "--adopt"], Some("yes\n"))
            .expect_success("adopt");
        project
            .run(&["fix", "--yes"], None)
            .expect_success("policy");
        assert_eq!(
            project
                .fixture
                .git(&["status", "--porcelain", "--", ".sops.yaml"]),
            ""
        );
        project.set("original").expect_success("set");
        project
    }
    fn run(&self, args: &[&str], input: Option<&str>) -> Run {
        let mut store = self.fixture.pass_env();
        if args.first() == Some(&"enroll") {
            store.extend(self.fixture.card_env());
        }
        let mut env: Vec<(&str, &str)> = store
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        // On a Mac the default temporary directory lies behind a link.
        let temporary = self.fixture.work.join("linked-tmp");
        if !temporary.exists() {
            let physical = self.fixture.work.join("physical-tmp");
            fs::create_dir(&physical).unwrap();
            std::os::unix::fs::symlink(&physical, &temporary).unwrap();
        }
        let temporary = temporary.to_str().unwrap();
        env.extend([
            ("TMPDIR", temporary),
            ("SAFIX_SIGNING_KEY", self.key.as_str()),
            ("SAFIX_NIX", "/absent/nix"),
            ("EDITOR", "/absent/editor"),
        ]);
        self.fixture.run_env(args, input, &env)
    }
    fn set(&self, value: &str) -> Run {
        self.run(&["set", "alice", "api_token"], Some(value))
    }
    fn add_generator(&self) {
        self.prepare_generator();
        self.approve_rules();
    }
    fn approve_rules(&self) {
        self.approve(&["sign", "--declarations"]);
    }
    fn approve(&self, args: &[&str]) -> Run {
        let store = self.fixture.pass_env();
        let mut env: Vec<_> = store
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        env.extend([
            ("SAFIX_SIGNING_KEY", self.key.as_str()),
            ("SAFIX_NIX", "/absent/nix"),
        ]);
        let run = self
            .fixture
            .approve_once(args, &env)
            .expect_success("approve signed rules");
        assert_eq!(run.stderr.matches("[y/N] ").count(), 1, "{}", run.stderr);
        run
    }
    fn prepare_generator(&self) {
        let path = self.fixture.repo.join("safix.toml");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(
            path,
            text.replace(
                "description = \"token\"",
                "type = \"password\", generate = true",
            ),
        )
        .unwrap();
        self.fixture.git(&["commit", "-qam", "enable generation"]);
    }
    fn document(&self) -> String {
        self.fixture
            .git(&["ls-files"])
            .lines()
            .find(|p| {
                std::path::Path::new(p)
                    .extension()
                    .is_some_and(|e| e == "yaml")
                    && !p.starts_with('.')
            })
            .unwrap()
            .to_owned()
    }
}

fn pin(p: &Project) -> String {
    safix_core::digest::sha256_hex(&fs::read(p.fixture.repo.join(".safix/roster")).unwrap())
}

#[test]
fn security_review_shows_recipients_before_adopting_or_replacing_trust() {
    let p = Project::new();
    let f = &p.fixture;
    let show = p.run(&["trust", "--show"], None).expect_success("trust");
    assert!(
        show.stderr.contains(&f.alice)
            && show
                .stderr
                .contains(&format!("SAFIX_TRUSTED_ROSTER={}", pin(&p)))
    );
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace(&f.alice, &f.bob)).unwrap();
    f.git(&["commit", "-qam", "replace a recipient"]);
    let refuse = p.run(&["sign", "--new-roster"], Some("no\n"));
    assert!(
        !refuse.succeeded() && refuse.stderr.contains(&f.alice) && refuse.stderr.contains(&f.bob),
        "{}",
        refuse.stderr
    );
}

#[test]
fn ci_pins_the_removal_of_a_restricted_key() {
    let p = Project::new();
    let f = &p.fixture;
    let (_, public) = f.signing_key("restricted");
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!(
            "{original}\n[signing.signers.bob]\nkey = '{}'\ndirectories = ['internal']\n",
            public.trim()
        ),
    )
    .unwrap();
    f.git(&["commit", "-qam", "scope a signer"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("add restricted signer");
    let before = pin(&p);
    let previous = f.git(&["rev-parse", "HEAD"]);
    fs::write(&path, original).unwrap();
    f.git(&["commit", "-qam", "remove restricted signer"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("remove restricted signer");
    let current = pin(&p);
    fs::remove_file(f.repo.join(".git/safix-trust")).unwrap();
    let check = |pins: &str| {
        f.run_env(
            &["get", "alice", "api_token"],
            None,
            &[("SAFIX_TRUSTED_ROSTER", pins)],
        )
    };
    assert_eq!(
        check(&before).expect_success("descendant").stdout,
        b"original"
    );
    assert_eq!(
        check(&current).expect_success("exact pin").stdout,
        b"original"
    );
    f.git(&["switch", "--detach", previous.trim()]);
    let run = check(&current);
    assert!(
        !run.succeeded() && run.stderr.contains("SAFIX_TRUSTED_ROSTER"),
        "{}",
        run.stderr
    );
}

#[test]
fn security_review_a_forced_reset_cannot_hide_behind_ci_pins() {
    let p = Project::new();
    let f = &p.fixture;
    p.set("later").expect_success("rotate");
    f.git(&["reset", "--hard", "HEAD^"]);
    let read = ["get", "alice", "api_token"];
    assert!(!p.run(&read, None).succeeded());
    let replay = f.run_env(&read, None, &[("SAFIX_TRUSTED_ROSTER", &pin(&p))]);
    assert!(
        !replay.succeeded() && replay.stderr.contains("newer version"),
        "{}",
        replay.stderr
    );
}

#[test]
fn security_review_a_detached_checkout_cannot_change_its_replay_anchor() {
    let p = Project::new();
    let f = &p.fixture;
    f.git(&["branch", "-M", "main"]);
    p.set("later").expect_success("rotate");
    f.git(&["switch", "--detach", "HEAD^"]);
    f.git(&["update-ref", "refs/remotes/origin/other", "HEAD"]);
    f.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/other",
    ]);
    let replay = p.run(&["get", "alice", "api_token"], None);
    assert!(
        !replay.succeeded() && replay.stderr.contains("newer version"),
        "{}",
        replay.stderr
    );
}

#[test]
fn security_review_siblings_are_not_successors_even_at_a_higher_serial() {
    let p = Project::new();
    let f = &p.fixture;
    let initial = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "sibling"]);
    p.set("different").expect_success("other write");
    p.set("unrelated").expect_success("advance sibling");
    f.git(&["switch", "-q", initial.trim()]);
    p.set("rotated").expect_success("rotate");
    f.git(&["restore", "--source=sibling", "--", "."]);
    f.git(&["commit", "-qam", "transplant sibling"]);
    let read = ["get", "alice", "api_token"];
    assert!(!p.run(&read, None).succeeded());
    let review = p.run(&["sign", &p.document()], Some("no\n"));
    assert!(
        review.stderr.contains("serial 2")
            && review.stderr.contains("serial 3")
            && review.stderr.contains("differs"),
        "{}",
        review.stderr
    );
    fs::remove_file(f.repo.join(".git/safix-trust")).unwrap();
    let replay = f.run_env(&read, None, &[("SAFIX_TRUSTED_ROSTER", &pin(&p))]);
    assert!(
        !replay.succeeded() && replay.stderr.contains("merge"),
        "{}",
        replay.stderr
    );
}

#[test]
fn security_review_removed_signers_still_count_in_history() {
    let p = Project::new();
    let f = &p.fixture;
    let (bob, public) = f.signing_key("bob");
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!(
            "{original}\n[signing.signers.bob]\nkey = '{}'\n",
            public.trim()
        ),
    )
    .unwrap();
    f.git(&["commit", "-qam", "add bob"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("add");
    let before = f.git(&["rev-parse", "HEAD"]);
    f.run_env(
        &["set", "alice", "api_token"],
        Some("rotated"),
        &[("SAFIX_SIGNING_KEY", bob.to_str().unwrap())],
    )
    .expect_success("write as bob");
    fs::write(&path, original).unwrap();
    f.git(&["commit", "-qam", "remove bob"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("remove");
    f.git(&[
        "restore",
        "--source",
        before.trim(),
        "--",
        ".",
        ":!.safix/roster",
        ":!.safix/rosters",
        ":!safix.toml",
    ]);
    f.git(&["commit", "-qam", "restore old statement"]);
    let review = p.run(&["sign", &p.document()], Some("no\n"));
    assert!(
        review.stderr.contains("bob") && review.stderr.contains("removed"),
        "{}",
        review.stderr
    );
    fs::remove_file(f.repo.join(".git/safix-trust")).unwrap();
    let replay = f.run_env(
        &["get", "alice", "api_token"],
        None,
        &[("SAFIX_TRUSTED_ROSTER", &pin(&p))],
    );
    assert!(
        !replay.succeeded() && replay.stderr.contains("newer version"),
        "{}",
        replay.stderr
    );
}

#[test]
fn security_review_signing_an_older_version_identifies_it_and_extends_the_newer_tip() {
    let p = Project::new();
    let f = &p.fixture;
    let file = p.document();
    let original = f.git(&["rev-parse", "HEAD"]);
    p.set("later").expect_success("rotate");
    f.git(&["restore", "--source=HEAD^", "--", "."]);
    f.git(&["commit", "-qam", "restore an old revision"]);
    let sign = p
        .run(&["sign", &file], Some("yes\n"))
        .expect_success("deliberate rollback");
    assert!(
        sign.stderr.contains("older version")
            && sign.stderr.contains(original.trim())
            && sign.stderr.contains("serial 1")
            && sign.stderr.contains("Readers: person alice ("),
        "{}",
        sign.stderr
    );
    let record = fs::read(f.repo.join(safix_core::signing::statement_path(&file))).unwrap();
    assert_eq!(
        safix_core::signing::Statement::parse(&record)
            .unwrap()
            .serial,
        3
    );
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("reviewed")
            .stdout,
        b"original"
    );
}

#[test]
fn security_review_a_retired_file_requires_a_fresh_signature() {
    let p = Project::with_entries("OTHER = { held_by = 'alice' }");
    let f = &p.fixture;
    let file = p.document();
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    let original = format!("{original}\n[users.bob]\nrecipient = '{}'\n", f.bob);
    fs::write(&path, &original).unwrap();
    f.git(&["commit", "-qam", "declare bob"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("roster");
    fs::write(
        &path,
        original.replace(
            "held_by = \"alice\"",
            "held_by = \"alice\", shared_with = ['bob']",
        ),
    )
    .unwrap();
    f.git(&["commit", "-qam", "move token"]);
    p.run(
        &["--accept-recipients", "set", "alice", "api_token"],
        Some("rotated"),
    )
    .expect_success("move");
    let read = ["get", "alice", "api_token"];
    assert_eq!(
        p.run(&read, None).expect_success("rotated").stdout,
        b"rotated"
    );
    let record = f.repo.join(".git/safix-trust");
    let memory = fs::read(&record).unwrap();
    p.run(&["set", "alice", "other"], Some("changed"))
        .expect_success("neighbour");
    fs::write(&record, memory).unwrap();
    fs::write(&path, original).unwrap();
    f.git(&["commit", "-qam", "restore former placement"]);
    let replay = p.run(&read, None);
    assert!(
        !replay.succeeded() && replay.stderr.contains("retired"),
        "{}",
        replay.stderr
    );
    p.run(&["sign", &file], Some("yes\n"))
        .expect_success("review move back");
    assert_eq!(
        p.run(&read, None).expect_success("reviewed move").stdout,
        b"original"
    );
}

#[test]
fn revoked_signatures_need_review_without_resetting_serials() {
    let mut p = Project::new();
    p.set("updated").expect_success("second serial");
    let file = p.document();
    let at = p
        .fixture
        .repo
        .join(safix_core::signing::statement_path(&file));
    let prior = safix_core::signing::Statement::parse(&fs::read(&at).unwrap()).unwrap();
    let (new_key, public) = p.fixture.signing_key("next");
    let previous = fs::read_to_string(format!("{}.pub", p.key)).unwrap();
    let config = p.fixture.repo.join("safix.toml");
    let original = fs::read_to_string(&config).unwrap();
    let both = format!(
        "{original}\n[signing.signers.bob]\nkey = \"{}\"\n",
        public.trim()
    );
    fs::write(&config, &both).unwrap();
    p.fixture.git(&["commit", "-qam", "add second signer"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("add second signer");
    let old_line = format!("signing_key = \"{}\"", previous.trim());
    for change in [
        original.replace(previous.trim(), public.trim()),
        both.replace(
            &old_line,
            &format!("{old_line}\nsigning_directories = [\"secrets\"]"),
        ),
        both.replace(&old_line, ""),
    ] {
        fs::write(&config, change).unwrap();
        p.fixture
            .git(&["commit", "-qam", "change signing authority"]);
        let head = p.fixture.git(&["rev-parse", "HEAD"]);
        let refused = p.run(&["sign", "--roster"], Some("yes\n"));
        assert!(
            !refused.succeeded() && refused.stderr.contains("another unrestricted signer"),
            "{}",
            refused.stderr
        );
        assert_eq!(p.fixture.git(&["rev-parse", "HEAD"]), head);
        assert_eq!(p.fixture.git(&["status", "--porcelain"]), "");
    }
    p.key = new_key.display().to_string();
    let changed = p
        .run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("replace signer");
    assert!(format!("{}{}", changed.output(), changed.stderr).contains(&file));
    let refused = p.run(&["get", "alice", "api_token"], None);
    assert!(
        !refused.succeeded()
            && refused.stderr.contains("no longer on the roster")
            && refused.stderr.contains(&format!("safix sign {file}")),
        "{}",
        refused.stderr
    );
    p.run(&["sign", &file], Some("yes\n"))
        .expect_success("review");
    let next = safix_core::signing::Statement::parse(&fs::read(&at).unwrap()).unwrap();
    assert_eq!(next.serial, prior.serial + 1);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"updated"
    );
}

#[test]
fn restored_commit_is_refused_even_without_local_observations() {
    let p = Project::new();
    p.set("later").expect_success("new statement");
    p.fixture.git(&["restore", "--source=HEAD~1", "--", "."]);
    p.fixture
        .git(&["commit", "-qam", "restore an old revision"]);
    fs::remove_file(p.fixture.repo.join(".git/safix-trust")).unwrap();
    let pin = pin(&p);
    let check = p.fixture.run_env(
        &["check"],
        None,
        &[("SAFIX_NIX", "/absent/nix"), ("SAFIX_TRUSTED_ROSTER", &pin)],
    );
    assert!(
        !check.succeeded() && check.stderr.contains("newer version"),
        "{}",
        check.stderr
    );
}

#[test]
fn a_detached_linked_checkout_shares_the_default_branch_record() {
    let p = Project::new();
    p.fixture.git(&["branch", "-M", "main"]);
    p.set("later").expect_success("new statement");
    let other = p.fixture.work.join("detached");
    p.fixture.git(&[
        "worktree",
        "add",
        "--detach",
        other.to_str().unwrap(),
        "HEAD~1",
    ]);
    let refused = p.fixture.run_env(
        &[
            "--entry",
            other.join("safix.toml").to_str().unwrap(),
            "get",
            "alice",
            "api_token",
        ],
        None,
        &[
            ("SAFIX_NIX", "/absent/nix"),
            ("SAFIX_REPO_ROOT", other.to_str().unwrap()),
        ],
    );
    assert!(
        !refused.succeeded() && refused.stderr.contains("newer version"),
        "{}",
        refused.stderr
    );
}

#[test]
fn pruning_an_orphan_removes_it_from_history_tip() {
    let p = Project::new();
    let path = ".safix/statements/obsolete.sig";
    fs::write(p.fixture.repo.join(path), b"obsolete").unwrap();
    p.fixture.git(&["add", path]);
    p.fixture.git(&["commit", "-qm", "obsolete statement"]);
    let missing = p.fixture.work.join("absent");
    let run = p.fixture.run_env(
        &["prune"],
        None,
        &[("SAFIX_SIGNING_KEY", missing.to_str().unwrap())],
    );
    assert!(
        !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
        "{}",
        run.stderr
    );
    assert!(p.fixture.repo.join(path).exists());
    p.run(&["prune", "--yes"], None).expect_success("prune");
    assert!(!p.fixture.git(&["ls-files"]).lines().any(|f| f == path));
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
}

#[test]
fn a_generated_public_output_and_its_private_key_share_a_statement() {
    let p = Project::with_entries(
        r#"DEPLOY_KEY = { held_by = "alice", type = "ssh_private_key", generate = { files = { DEPLOY_PUBLIC = { output = "public", secret = false } } } }
DEPLOY_PUBLIC = { held_by = "alice" }"#,
    );
    p.run(&["generate", "alice", "deploy_key"], None)
        .expect_success("generate the keypair");
    p.run(&["get", "alice", "deploy_public"], None)
        .expect_success("verify the generated public output");
    p.run(&["check"], None).expect_success("verify all records");
}

#[test]
fn losing_the_key_after_the_probe_leaves_the_index_and_file_untouched() {
    let p = Project::new();
    let f = &p.fixture;
    let editor = f.scratch("withdraw");
    fs::write(
        &editor,
        "set -eu\nrm -- \"$SAFIX_SIGNING_KEY\"\nprintf changed > \"$1\"\n",
    )
    .unwrap();
    let head = f.git(&["rev-parse", "HEAD"]);
    let run = f.run_env(
        &["edit", "--allow-disk-staging", "alice", "api_token"],
        None,
        &[
            ("SAFIX_SIGNING_KEY", &p.key),
            ("EDITOR", &format!("/bin/sh {}", editor.display())),
        ],
    );
    assert!(
        !run.succeeded()
            && !std::path::Path::new(&p.key).exists()
            && run.stderr.contains("signing"),
        "{}",
        run.stderr
    );
    assert_eq!(head, f.git(&["rev-parse", "HEAD"]));
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
}

#[test]
fn challenge_the_author_before_editing_or_reading_import_input() {
    let p = Project::new();
    fs::remove_file(&p.key).unwrap();
    for args in [
        &["edit", "--allow-disk-staging", "alice", "api_token"][..],
        &["import", "alice", "-"],
        &["set", "alice", "api_token"],
        &["fix", "--yes"],
        &["sign", "--roster"],
        &["sign", &p.document()],
    ] {
        let run = p.fixture.run_env(
            args,
            Some("not an import"),
            &[("SAFIX_SIGNING_KEY", &p.key), ("EDITOR", "/absent/editor")],
        );
        assert!(
            !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
            "{args:?} {}",
            run.stderr
        );
    }
}

#[test]
fn a_forged_public_output_is_refused_before_display() {
    let p = Project::with_entries(
        r#"WG_KEY = { held_by = "alice", type = "wireguard_private_key", generate = { files = { WG_PUBLIC = { output = "public", secret = false } } } }
WG_PUBLIC = { held_by = "alice" }"#,
    );
    let statement = fs::read(
        p.fixture
            .repo
            .join(safix_core::signing::statement_path(&p.document())),
    )
    .unwrap();
    let path = safix_core::signing::Statement::parse(&statement)
        .unwrap()
        .files
        .into_keys()
        .find(|name| name.ends_with("/value"))
        .unwrap();
    let output = p.fixture.repo.join(&path);
    fs::create_dir_all(output.parent().unwrap()).unwrap();
    fs::write(output, b"forged-public-output").unwrap();
    for args in [
        &["get", "alice", "wg_public"][..],
        &["check"],
        &["set", "alice", "api_token"],
        &["sync", "pass"],
    ] {
        let run = p.run(args, Some("new"));
        assert!(
            !run.succeeded() && run.stderr.contains(&path),
            "{args:?} {}",
            run.stderr
        );
        assert!(!run.output().contains("forged-public-output"));
    }
}

#[test]
fn starting_over_requires_the_raw_age_audience_before_any_signature() {
    let p = Project::with_entries(r#"PAYLOAD = { format = "age", held_by = "alice" }"#);
    p.run(&["set", "alice", "payload"], Some("opaque"))
        .expect_success("age file");
    let f = &p.fixture;
    let files = f.git(&["ls-files"]);
    let stored = |extension: &str| {
        files
            .lines()
            .find(|path| std::path::Path::new(path).extension() == Some(extension.as_ref()))
            .unwrap()
    };
    let audience = stored("audience");
    let ciphertext = stored("age");
    for damage in [Some("stale"), None] {
        if let Some(text) = damage {
            fs::write(f.repo.join(audience), text).unwrap();
        } else {
            fs::remove_file(f.repo.join(audience)).unwrap();
        }
        f.git(&["commit", "-qam", "lose audience record"]);
        let head = f.head();
        let refusal = p.run(&["sign", "--new-roster"], Some("yes\n"));
        assert!(
            !refusal.succeeded()
                && refusal.stderr.contains(ciphertext)
                && refusal.stderr.contains("safix fix"),
            "{}",
            refusal.stderr
        );
        assert_eq!(head, f.head());
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
}

#[test]
fn a_new_entry_and_a_rename_keep_the_old_entry_readable() {
    let p = Project::new();
    let f = &p.fixture;
    let path = f.repo.join("safix.toml");
    let before = fs::read_to_string(&path).unwrap();
    let both = before.replace(
        "[profiles.default]",
        "[profiles.default]\nNEW = { held_by = 'alice' }",
    );
    fs::write(&path, &both).unwrap();
    let value = p
        .run(&["get", "alice", "api_token"], None)
        .expect_success("read before rename");
    p.run(
        &["set", "alice", "new"],
        Some(std::str::from_utf8(&value.stdout).unwrap()),
    )
    .expect_success("write the new entry");
    let retired = both
        .replace(
            "API_TOKEN = { description = \"token\", held_by = \"alice\" }",
            "",
        )
        .replace("name = \"api_token\"", "name = \"new\"");
    fs::write(&path, retired).unwrap();
    assert_eq!(
        p.run(&["get", "alice", "new"], None)
            .expect_success("new value")
            .stdout,
        value.stdout
    );
    let check = p.run(&["check", "--json"], None);
    assert!(
        check.output().contains("api_token"),
        "{} {}",
        check.output(),
        check.stderr
    );
    p.run(&["set", "alice", "new"], Some("changed"))
        .expect_success("update the new entry");
    assert_eq!(p.run(&["get", "alice", "new"], None).stdout, b"changed");
}

#[test]
fn several_squashed_writes_build_on_the_last_seen_main_version() {
    let p = Project::new();
    let f = &p.fixture;
    f.git(&["branch", "-M", "main"]);
    let read = ["get", "alice", "api_token"];
    p.run(&read, None).expect_success("main tip");
    f.git(&["switch", "-qc", "work"]);
    p.set("first").expect_success("first write");
    p.set("last").expect_success("second write");
    f.git(&["switch", "-q", "main"]);
    f.git(&["merge", "--squash", "work"]);
    f.git(&["commit", "-qm", "apply work as one commit"]);
    f.git(&["branch", "-D", "work"]);
    assert_eq!(
        p.run(&read, None).expect_success("squash merge").stdout,
        b"last"
    );
}

#[test]
fn raw_age_and_its_recipient_record_must_both_match() {
    let p = Project::with_entries(r#"PAYLOAD = { format = "age", held_by = "alice" }"#);
    p.run(&["set", "alice", "payload"], Some("opaque"))
        .expect_success("raw age write");
    assert_eq!(p.run(&["get", "alice", "payload"], None).stdout, b"opaque");
    p.run(&["check", "--json"], None)
        .expect_success("signed audience binds these bytes to the declared readers");
    let files = p.fixture.git(&["ls-files"]);
    for suffix in [".age", ".audience"] {
        let name = files
            .lines()
            .find(|f| f.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing {suffix} among {files}"));
        let at = p.fixture.repo.join(name);
        let original = fs::read(&at).unwrap();
        fs::write(&at, b"substitution").unwrap();
        let run = p.run(&["get", "alice", "payload"], None);
        assert!(
            !run.succeeded() && run.stderr.contains(name),
            "{}",
            run.stderr
        );
        assert_eq!(run.stdout.len(), 0);
        fs::write(at, original).unwrap();
    }
}

#[test]
fn service_rotation_merges_one_whole_signed_unit_or_refuses_both() {
    if !harness::envelope_or_skip() {
        return;
    }
    for competing in [false, true] {
        let p = Project::with_entries(r#"OTHER = { held_by = "alice" }"#);
        let f = &p.fixture;
        let file = f.repo.join("safix.toml");
        let edit = fs::read_to_string(&file).unwrap().replace(
            "description = \"token\"",
            r#"type = "hex", generate.service = { verify = "echo both", change = "exit 1", retire = "exit 1" }"#,
        );
        fs::write(file, edit).unwrap();
        f.git(&["commit", "-qam", "enable overlapping credentials"]);
        p.approve_rules();
        let branch = f.git(&["branch", "--show-current"]);
        let rotate = &["rotate", "alice", "api_token"];
        let get = &["get", "alice", "api_token"];
        f.git(&["switch", "-qc", "incoming"]);
        p.run(rotate, None).expect_success("promote incoming");
        let current = p.run(get, None).expect_success("promoted").stdout;
        f.git(&["switch", "-q", branch.trim()]);
        if competing {
            p.run(rotate, None).expect_success("promote locally");
        } else {
            p.run(&["set", "alice", "other"], Some("independent"))
                .expect_success("edit another key");
        }
        merge_incoming(&p);
        let index = f.git(&["ls-files", "--stage"]);
        let run = p.run(&["merge", "--ours-all"], None);
        if competing {
            run.expect_refusal("two rotations").says("alice/api_token");
            assert_eq!(index, f.git(&["ls-files", "--stage"]));
        } else {
            run.expect_success("merge while awaiting retirement");
            f.git(&["commit", "-qm", "merge independent change"]);
            assert!(
                p.run(get, None)
                    .expect_success("current")
                    .stdout
                    .eq(&current)
            );
            assert!(
                p.run(&["get", "--previous", "alice", "api_token"], None)
                    .expect_success("previous")
                    .stdout
                    .eq(b"original")
            );
            assert!(
                p.run(&["get", "alice", "other"], None)
                    .expect_success("unrelated entry")
                    .stdout
                    .eq(b"independent")
            );
        }
    }
}

#[test]
fn service_rotation_authenticates_scripts_and_saved_values() {
    if !harness::envelope_or_skip() {
        return;
    }
    let p = Project::new();
    let file = p.fixture.repo.join("safix.toml");
    let edit = fs::read_to_string(&file).unwrap().replace(
        "description = \"token\"",
        r#"type = "hex", generate.service = { verify = "exit 1", change = "exit 1" }"#,
    );
    fs::write(&file, edit).unwrap();
    p.fixture
        .git(&["commit", "-qam", "enable service rotation"]);
    let rotate = &["rotate", "alice", "api_token"];
    let read = &["get", "--pending", "alice", "api_token"];
    p.run(rotate, None).expect_refusal("unapproved scripts");
    let path = p
        .fixture
        .repo
        .join("state/safix/definitions/alice/api_token.safix-rotation");
    assert!(!path.exists());
    p.approve_rules();
    p.run(rotate, None)
        .expect_refusal("unknown service state")
        .says("Unknown service state");
    let corrected = fs::read_to_string(&file)
        .unwrap()
        .replace("verify = \"exit 1\"", "verify = \"echo old\"");
    fs::write(&file, &corrected).unwrap();
    p.fixture.git(&["commit", "-qam", "correct verify"]);
    let abandon = &["rotate", "--abandon", "alice", "api_token"];
    p.run(abandon, None).expect_refusal("unapproved correction");
    p.approve_rules();
    fs::write(
        &file,
        format!(
            "{corrected}\n[users.alice.recovery_recipients.paper]\nkey = '{}'\n",
            p.fixture.bob
        ),
    )
    .unwrap();
    p.fixture.git(&["commit", "-qam", "declare recovery"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("approve recovery");
    p.run(&["--accept-recipients", "fix"], None)
        .expect_success("signed rewrap");
    let changed = p.fixture.paths_in("HEAD");
    assert!(
        changed.contains(&p.document()) && changed.iter().any(|s| s.ends_with(".safix-rotation"))
    );
    let pending = p
        .run(read, None)
        .expect_success("authenticated pending value");
    assert!(!pending.stdout.is_empty() && pending.stdout != b"original");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{original} ")).unwrap();
    let refused = p.run(read, None);
    assert!(!refused.succeeded() && refused.stdout.is_empty());
    fs::write(&path, original).unwrap();
    p.run(abandon, None)
        .expect_success("corrected script verifies old only");
    assert!(!path.exists());
}

#[test]
fn pinned_ci_detects_a_replaced_ciphertext_without_an_identity() {
    let p = Project::new();
    let fingerprint = pin(&p);
    let env = [
        ("SAFIX_TRUSTED_ROSTER", fingerprint.as_str()),
        ("SAFIX_NIX", "/absent/nix"),
        ("SOPS_AGE_KEY_FILE", "/absent/age"),
    ];
    fs::remove_file(p.fixture.repo.join(".git/safix-trust")).unwrap();
    p.fixture
        .run_env(&["check"], None, &env)
        .expect_success("check with fingerprints only");
    p.fixture.make_sops_file(&p.document(), &["api_token"]);
    let check = p.fixture.run_env(&["check"], None, &env);
    assert!(
        !check.succeeded() && check.stderr.contains(&p.document()),
        "{}",
        check.stderr
    );
}

#[test]
fn piped_confirmation_cannot_replace_trust() {
    let p = Project::new();
    let path = p.fixture.repo.join(".git/safix-trust");
    let before = fs::read(&path).unwrap();
    let run = p.run(&["trust"], Some("yes\n"));
    assert!(!run.succeeded());
    assert!(run.stderr.contains("terminal"), "{}", run.stderr);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn unrelated_damage_blocks_check_but_not_get() {
    let p = Project::new();
    let path = p.fixture.repo.join(".safix/statements/unknown.sig");
    fs::write(path, b"invalid").unwrap();
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
    let check = p.run(&["check"], None);
    assert!(!check.succeeded());
    assert!(check.stderr.contains("unknown.sig"), "{}", check.stderr);
}

#[test]
fn an_inbound_sync_checks_the_signer_before_reading_the_store() {
    let mut p = Project::new();
    let f = &p.fixture;
    let declarations = f.repo.join("safix.toml");
    let original = fs::read_to_string(&declarations).unwrap();
    fs::write(
        &declarations,
        original.replace("safix-to-pass", "pass-to-safix"),
    )
    .unwrap();
    f.git(&["commit", "-qam", "pull from pass"]);
    p.approve_rules();
    f.pass_seed("alice/api", "incoming\n");
    let key = std::mem::replace(&mut p.key, "/absent/signer".to_owned());
    let refused = p.run(&["sync", "pass"], None);
    assert!(
        !refused.succeeded() && refused.stderr.contains("SAFIX_SIGNING_KEY"),
        "{}",
        refused.stderr
    );
    assert!(
        f.pass_recorded("argv").is_empty(),
        "the store was opened before authorization"
    );
    p.key = key;
    p.run(&["sync", "pass"], None)
        .expect_success("pull and sign");
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"incoming\n"
    );
}

#[test]
fn signed_write_and_substitution() {
    let p = Project::new();
    let path = p.document();
    let statement = safix_core::signing::statement_path(&path);
    let changed = p.fixture.git(&["show", "--format=", "--name-only", "HEAD"]);
    assert!(changed.lines().any(|f| f == path));
    assert!(changed.lines().any(|f| f == statement));
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
    p.fixture.make_sops_file(&path, &["api_token"]);
    let head = p.fixture.git(&["rev-parse", "HEAD"]);
    for args in [
        &["get", "alice", "api_token"][..],
        &["check"],
        &["view", "alice", "api_token"],
        &["list", "alice"],
        &["env", "--only", "api_token", "--format", "json", "alice"],
        &["edit", "--allow-disk-staging", "alice", "api_token"],
        &["prune", "--yes"],
        &["enroll", "alice"],
        &["check", "--json"],
        &["fix", "--yes"],
        &["set", "alice", "api_token"],
        &["run", "--only", "api_token", "alice", "--", "true"],
        &["audit", "pass"],
        &["sync", "pass"],
    ] {
        let run = p.run(args, Some("different"));
        assert!(!run.succeeded(), "{args:?}");
        if args.contains(&"--json") {
            let json: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
            assert_eq!(
                json["findings"][0]["code"],
                "safix::check::signature_invalid"
            );
            assert_eq!(json["findings"][0]["fails"], true);
            assert_eq!(json["entries"], serde_json::json!([]));
        }
        assert!(
            format!("{}{}", run.output(), run.stderr).contains(&path),
            "{args:?}: {} {}",
            run.output(),
            run.stderr
        );
    }
    assert!(p.fixture.pass_holds("alice/api").is_none());
    let imported = p.run(&["import", "alice", "-"], Some("API_TOKEN=changed\n"));
    assert!(
        !imported.succeeded() && imported.stderr.contains(&path),
        "{}",
        imported.stderr
    );
    p.add_generator();
    for command in ["generate", "rotate"] {
        let run = p.run(&[command, "alice", "api_token"], None);
        assert!(
            !run.succeeded() && run.stderr.contains(&path),
            "{command}: {}",
            run.stderr
        );
    }
    assert_eq!(head.trim(), p.fixture.git(&["rev-parse", "HEAD~2"]).trim());
}

#[test]
fn credential_delivery_rejects_a_replaced_file() {
    let p = Project::with_entries(
        "AWS_ACCESS_KEY_ID = { held_by = 'alice' }\nAWS_SECRET_ACCESS_KEY = { held_by = 'alice' }",
    );
    let path = p.document();
    p.fixture
        .make_sops_file(&path, &["aws_access_key_id", "aws_secret_access_key"]);
    let run = p.run(&["credential", "aws", "--all", "alice"], None);
    assert!(
        !run.succeeded() && run.stdout.is_empty() && run.stderr.contains(&path),
        "{}",
        run.stderr
    );
}

#[test]
fn a_script_never_sees_an_unverified_dependency() {
    if !harness::envelope_or_skip() {
        return;
    }
    let p = Project::with_entries(
        r#"[profiles.default.PROBE]
held_by = "alice"
format = "age"
[profiles.default.PROBE.generate]
dependencies = ["API_TOKEN"]
script = 'printf generated > "$out/probe"'"#,
    );
    let path = p.document();
    p.fixture.make_sops_file(&path, &["api_token"]);
    let before = p.fixture.git(&["rev-parse", "HEAD"]);
    let run = p.run(&["generate", "alice", "probe"], None);
    assert!(
        !run.succeeded() && run.stderr.contains(&path),
        "{}",
        run.stderr
    );
    assert_eq!(p.fixture.git(&["rev-parse", "HEAD"]), before);
}

#[test]
fn a_generator_and_rotation_probe_the_author_before_a_value_prompt() {
    if !harness::envelope_or_skip() {
        return;
    }
    let p = Project::with_entries(
        r#"[profiles.default.PROBE]
held_by = "alice"
[profiles.default.PROBE.generate]
prompts.prefix = { type = "line", description = "private prefix" }
script = 'printf generated > "$out/probe"'"#,
    );
    fs::remove_file(&p.key).unwrap();
    for command in ["generate", "rotate"] {
        let run = p.run(&[command, "alice", "probe"], None);
        assert!(
            !run.succeeded()
                && run.stderr.contains("SAFIX_SIGNING_KEY")
                && !run.stderr.contains("private prefix"),
            "{command}: {}",
            run.stderr
        );
    }
}

#[test]
fn a_stray_ciphertext_has_no_statement_to_consult() {
    let p = Project::new();
    let file = p.fixture.repo.join(p.document());
    fs::copy(&file, file.with_file_name("extra.yaml")).unwrap();
    let run = p.run(&["check"], None);
    assert!(
        !run.succeeded() && run.stderr.contains("extra.yaml") && run.stderr.contains("unsigned"),
        "{}",
        run.stderr
    );
}

#[test]
fn only_projects_with_plans_archive_history_and_prune_keeps_reachable_versions() {
    let p = Project::new();
    let f = &p.fixture;
    let statement = f
        .repo
        .join(safix_core::signing::statement_path(&p.document()));
    let archive = f.repo.join(".safix/ancestors");
    let archived = || {
        archive.join(safix_core::digest::sha256_hex(
            &fs::read(&statement).unwrap(),
        ))
    };
    let first = archived();
    p.set("before plan").expect_success("first rotation");
    assert!(!archive.exists());
    p.approve(&["sign", "--user", "alice"]);
    assert!(first.exists());
    let second = archived();
    p.set("after plan").expect_success("second rotation");
    let unused = archived();
    fs::copy(&statement, &unused).unwrap();
    p.run(&["prune", "--yes"], None).expect_success("prune");
    assert!(!unused.exists());
    assert!(first.exists() && second.exists());
    fs::remove_file(first).unwrap();
    let out = f.work.join("gap");
    p.run(
        &[
            "bundle",
            "alice",
            "--user",
            "--output",
            out.to_str().unwrap(),
        ],
        None,
    )
    .expect_success("a new installation needs no history");
}

#[test]
fn personal_plan_survives_rotation_but_not_relocation_or_deletion() {
    let p = Project::new();
    let f = &p.fixture;
    let first = p.approve(&["sign", "--user", "alice"]);
    assert!(first.stderr.contains("api_token"));
    let plan = f.repo.join(f.git(&["ls-files", ".safix/plans"]).trim());
    let signed = fs::read(&plan).unwrap();
    p.set("replacement").expect_success("rotate");
    let out = f.work.join("personal");
    let build = [
        "bundle",
        "alice",
        "--user",
        "--output",
        out.to_str().unwrap(),
    ];
    p.run(&build, None).expect_success("same plan");
    assert_eq!(fs::read(&plan).unwrap(), signed);
    fs::remove_dir_all(&out).unwrap();
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        original.replace("description = \"token\"", "path = '/tmp/moved'"),
    )
    .unwrap();
    assert!(!p.run(&["check"], None).succeeded());
    assert!(!p.run(&build, None).succeeded());
    assert!(!out.exists());
    let review = p.approve(&build);
    assert!(review.stderr.contains("/tmp/moved") && review.stderr.contains("%r/safix/api_token"));
    assert!(
        review.stderr.contains("entries unchanged")
            && !review.stderr.contains("Identity: age file")
    );
    let full = p
        .run(&["sign", "--user", "alice", "--full"], None)
        .expect_success("inspect approved plan");
    assert!(full.stderr.contains("/tmp/moved") && full.stderr.contains("Identity: age file"));
    fs::remove_file(plan).unwrap();
    assert!(!p.run(&["check"], None).succeeded());
}

#[test]
fn a_changed_machine_input_never_reaches_a_bundle_or_transport() {
    let p = Project::new();
    let f = &p.fixture;
    let path = f.repo.join("safix.toml");
    let mut text = fs::read_to_string(&path).unwrap();
    text = text.replace(
        "[profiles.default]",
        "[profiles.default]\nSHARED = { held_by = 'alice', shared_with = ['web'] }",
    );
    writeln!(text, "\n[machines.web]\nrecipient = '{}'", f.bob).unwrap();
    fs::write(&path, &text).unwrap();
    f.git(&["commit", "-qam", "declare web"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("add web");
    p.run(&["fix", "--yes"], None)
        .expect_success("refresh policy");
    p.run(
        &["--accept-recipients", "set", "alice", "shared"],
        Some("first"),
    )
    .expect_success("write web value");
    let file = f
        .paths_in("HEAD")
        .into_iter()
        .find(|p| std::path::Path::new(p).extension() == Some(std::ffi::OsStr::new("yaml")))
        .unwrap();
    let out = f.work.join("offline");
    let build = ["bundle", "web", "--output", out.to_str().unwrap()];
    assert!(!p.run(&build, None).succeeded());
    assert!(!out.exists());
    let review = p.approve(&["sign", "--machine", "web"]);
    assert!(review.stderr.contains("/run/safix/shared"));
    p.run(&build, None).expect_success("verified bundle");
    fs::remove_dir_all(&out).unwrap();
    f.make_sops_file(&file, &["shared"]);
    for args in [build, ["deploy", "web", "--to", "nobody@invalid.invalid"]] {
        let run = p.run(&args, None);
        assert!(
            !run.succeeded() && run.stderr.contains(&file),
            "{args:?} {}",
            run.stderr
        );
    }
    assert!(!out.exists());
    fs::write(path, text.replace(&f.bob, &f.alice)).unwrap();
    let run = p.run(
        &[
            "upload",
            "web",
            "--directory",
            out.to_str().unwrap(),
            "--identity",
            "/absent",
        ],
        None,
    );
    assert!(
        !run.succeeded() && run.stderr.contains("roster"),
        "{}",
        run.stderr
    );
    assert!(!out.exists());
}

#[test]
fn branch_switch_is_not_a_replay() {
    let p = Project::new();
    let initial = p.fixture.git(&["branch", "--show-current"]);
    p.fixture.git(&["switch", "-qc", "feature"]);
    p.set("feature").expect_success("feature write");
    p.fixture.git(&["switch", "-q", initial.trim()]);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
    p.set("newer").expect_success("main write");
    p.fixture.git(&["restore", "--source=HEAD~1", "--", "."]);
    assert!(!p.run(&["get", "alice", "api_token"], None).succeeded());
    let older = p
        .run(&["--allow-older", "get", "alice", "api_token"], None)
        .expect_success("explicit replay");
    assert_eq!(older.stdout, b"original");
    assert!(older.stderr.contains(&p.document()));
}

#[test]
fn unsigned_input_never_reaches_a_generator() {
    if !harness::envelope_or_skip() {
        return;
    }
    let p = Project::new();
    p.add_generator();
    let path = p.document();
    fs::remove_file(
        p.fixture
            .repo
            .join(safix_core::signing::statement_path(&path)),
    )
    .unwrap();
    let run = p.run(&["generate", "alice", "api_token"], None);
    assert!(!run.succeeded());
    assert!(run.stderr.contains("Missing statement"), "{}", run.stderr);
}

#[test]
fn a_replaced_roster_record_or_declaration_blocks_readers_and_writers() {
    let p = Project::new();
    let path = p.document();
    let statement = fs::read(
        p.fixture
            .repo
            .join(safix_core::signing::statement_path(&path)),
    )
    .unwrap();
    let record = safix_core::signing::Statement::parse(&statement)
        .unwrap()
        .files
        .into_iter()
        .find(|(f, hash)| f != &path && hash.is_some())
        .unwrap()
        .0;
    let toml = fs::read_to_string(p.fixture.repo.join("safix.toml")).unwrap();
    let head = p.fixture.git(&["rev-parse", "HEAD"]);
    let (_, other) = p.fixture.signing_key("other");
    for (target, substitution) in [
        (record.as_str(), "forged".to_owned()),
        (".safix/roster", "forged".to_owned()),
        ("safix.toml", toml.replace(&p.fixture.alice, &p.fixture.bob)),
        (
            "safix.toml",
            format!(
                "{toml}\n[signing.signers.other]\nkey = '{}'\n",
                other.trim()
            ),
        ),
        (
            "safix.toml",
            toml.replace("[signing]\nrequired = true\n", "")
                .lines()
                .filter(|s| !s.starts_with("signing_key"))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    ] {
        let at = p.fixture.repo.join(target);
        let original = fs::read(&at).unwrap();
        fs::write(&at, substitution).unwrap();
        for args in [
            &["check"][..],
            &["get", "alice", "api_token"],
            &["fix", "--yes"],
            &["set", "alice", "api_token"],
            &["sync", "pass"],
        ] {
            let run = p.run(args, Some("different"));
            assert!(!run.succeeded(), "{args:?} accepted {target}");
            assert!(!run.output().contains("original"));
        }
        assert!(p.fixture.pass_holds("alice/api").is_none());
        assert_eq!(head, p.fixture.git(&["rev-parse", "HEAD"]));
        fs::write(at, original).unwrap();
    }
}

#[test]
fn a_repo_key_cannot_substitute_for_a_missing_personal_key() {
    let p = Project::new();
    let head = p.fixture.git(&["rev-parse", "HEAD"]);
    let key = p.fixture.repo.join("signer");
    fs::rename(&p.key, &key).unwrap();
    p.fixture
        .git(&["config", "user.signingkey", key.to_str().unwrap()]);
    let run = p.set("different");
    assert!(
        !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
        "{}",
        run.stderr
    );
    assert_eq!(head, p.fixture.git(&["rev-parse", "HEAD"]));
    assert_eq!(
        p.fixture
            .git(&["status", "--porcelain", "--untracked-files=no"]),
        ""
    );
}

fn merge_incoming(p: &Project) {
    let result = Command::new(harness::real_git())
        .current_dir(&p.fixture.repo)
        .env("HOME", &p.fixture.work)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.org",
            "merge",
            "--no-edit",
            "incoming",
        ])
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn roster_rollback_is_refused_across_linked_checkouts() {
    let p = Project::new();
    let f = &p.fixture;
    f.git(&["branch", "-M", "main"]);
    let path = f.repo.join("safix.toml");
    let original = fs::read_to_string(&path).unwrap();
    let (bob, public) = f.signing_key("other");
    fs::write(
        &path,
        format!(
            "{original}\n[signing.signers.bob]\nkey = '{}'\n",
            public.trim()
        ),
    )
    .unwrap();
    f.git(&["commit", "-qam", "support a second signer"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("add signer");
    let previous = f.git(&["rev-parse", "HEAD"]);
    let other = f.work.join("linked");
    f.git(&[
        "worktree",
        "add",
        "--detach",
        other.to_str().unwrap(),
        "HEAD",
    ]);
    let linked = || {
        f.run_env(
            &[
                "--entry",
                other.join("safix.toml").to_str().unwrap(),
                "get",
                "alice",
                "api_token",
            ],
            None,
            &[
                ("SAFIX_NIX", "/absent/nix"),
                ("SAFIX_REPO_ROOT", other.to_str().unwrap()),
            ],
        )
    };
    assert_eq!(linked().expect_success("shared tip").stdout, b"original");
    fs::write(&path, original).unwrap();
    f.git(&["commit", "-qam", "remove second signer"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("remove signer");
    let current = f.git(&["rev-parse", "HEAD"]);
    let refused_roster = |run: Run| {
        assert!(
            !run.succeeded() && run.stderr.contains("roster"),
            "{}",
            run.stderr
        );
    };
    refused_roster(linked());
    f.git(&["switch", "-qc", "stale", previous.trim()]);
    let read = ["get", "alice", "api_token"];
    let refused = p.run(&read, None);
    assert!(
        !refused.succeeded() && refused.stderr.contains("--allow-older"),
        "{}",
        refused.stderr
    );
    let deliberate = p
        .run(&["--allow-older", "get", "alice", "api_token"], None)
        .expect_success("deliberate read");
    assert_eq!(deliberate.stdout, b"original");
    assert_eq!(
        deliberate.stderr.matches("--allow-older: roster").count(),
        1
    );
    // Another clone, unaware of the removal, signs a new value on this old line.
    let record = f.repo.join(".git/safix-trust");
    let trust = fs::read(&record).unwrap();
    fs::remove_file(&record).unwrap();
    let pins = pin(&p);
    f.run_env(
        &["set", "alice", "api_token"],
        Some("replaced"),
        &[
            ("SAFIX_NIX", "/absent/nix"),
            ("SAFIX_TRUSTED_ROSTER", &pins),
            ("SAFIX_SIGNING_KEY", bob.to_str().unwrap()),
        ],
    )
    .expect_success("write from the older clone");
    fs::write(record, trust).unwrap();
    refused_roster(p.run(&read, None));
    f.git(&["branch", "-f", "main", previous.trim()]);
    f.git(&["switch", "-q", "main"]);
    refused_roster(p.run(&read, None));
    f.git(&["switch", "-q", "--detach", current.trim()]);
    assert_eq!(
        p.run(&read, None).expect_success("original main").stdout,
        b"original"
    );
}

#[test]
fn independent_roster_updates_need_both_parents_and_approval() {
    let p = Project::new();
    let path = p.fixture.repo.join("safix.toml");
    let common = fs::read_to_string(&path).unwrap();
    let branch = p.fixture.git(&["branch", "--show-current"]);
    let (carol, _) = p.fixture.new_identity("carol");
    let bob = format!("\n[users.bob]\nrecipient = \"{}\"\n", p.fixture.bob);
    let carol = format!("\n[users.carol]\nrecipient = \"{carol}\"\n");
    let update = |user: &str| {
        fs::write(&path, format!("{common}{user}")).unwrap();
        p.fixture.git(&["commit", "-qam", "declare recipient"]);
        p.run(&["sign", "--roster"], Some("yes\n"))
            .expect_success("update roster");
    };
    p.fixture.git(&["switch", "-qc", "incoming"]);
    update(&bob);
    p.fixture.git(&["switch", "-q", branch.trim()]);
    let read = ["get", "alice", "api_token"];
    assert_eq!(
        p.run(&read, None).expect_success("return to main").stdout,
        b"original"
    );
    update(&carol);
    p.fixture.git(&["switch", "-q", "incoming"]);
    assert_eq!(
        p.run(&read, None)
            .expect_success("return to incoming")
            .stdout,
        b"original"
    );
    p.fixture.git(&["switch", "-q", branch.trim()]);
    assert_eq!(
        p.run(&read, None).expect_success("sibling roster").stdout,
        b"original"
    );
    merge_incoming(&p);
    let merged = format!("{common}{bob}{carol}");
    let renamed = merged.replace("signing_key = ", "[signing.signers.delegate]\nkey = ");
    fs::write(&path, renamed).unwrap();
    p.fixture.git(&["add", "safix.toml"]);
    let conflicts = p.fixture.git(&["ls-files", "-u"]);
    let refused = p.run(&["merge"], Some("yes\n"));
    assert!(
        !refused.succeeded() && refused.stderr.contains("another unrestricted signer"),
        "{}",
        refused.stderr
    );
    assert_eq!(conflicts, p.fixture.git(&["ls-files", "-u"]));
    fs::write(path, merged).unwrap();
    p.fixture.git(&["add", "safix.toml"]);
    let before = p.fixture.git(&["ls-files", "-u"]);
    let refused = p.run(&["merge"], Some("no\n"));
    assert!(
        !refused.succeeded() && refused.stderr.contains("roster"),
        "{}",
        refused.stderr
    );
    assert_eq!(before, p.fixture.git(&["ls-files", "-u"]));
    p.run(&["merge"], Some("yes\n"))
        .expect_success("merge roster");
    let roster = safix_core::signing::Roster::parse(
        &fs::read(p.fixture.repo.join(".safix/roster")).unwrap(),
    )
    .unwrap();
    assert_eq!(roster.serial, 3);
    assert_eq!(roster.parents.len(), 2);
    assert!(roster.recipients.contains_key("bob") && roster.recipients.contains_key("carol"));
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"original"
    );
}

#[test]
fn sharing_with_an_existing_reader_needs_explicit_approval() {
    sharing_needs_approval("held_by = 'alice', shared_with = ['bob']");
}

#[test]
fn security_review_a_new_carrier_needs_approval() {
    sharing_needs_approval("carried_by = ['alice', 'bob'], shared = true");
}

fn sharing_needs_approval(grant: &str) {
    let p = Project::new();
    let path = p.fixture.repo.join("safix.toml");
    let mut toml = fs::read_to_string(&path).unwrap();
    writeln!(toml, "\n[users.bob]\nrecipient = \"{}\"", p.fixture.bob).unwrap();
    fs::write(&path, &toml).unwrap();
    p.fixture.git(&["commit", "-qam", "declare bob"]);
    let denied = p.run(
        &["--accept-recipients", "set", "alice", "api_token"],
        Some("replacement"),
    );
    assert!(
        !denied.succeeded() && denied.stderr.contains("sign --roster"),
        "{}",
        denied.stderr
    );
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("update roster");
    fs::write(
        path,
        toml.replace(
            "[profiles.default]",
            &format!("[profiles.default]\nSHARED_TOKEN = {{ {grant} }}"),
        ),
    )
    .unwrap();
    p.fixture.git(&["commit", "-qam", "share with bob"]);
    let head = p.fixture.git(&["rev-parse", "HEAD"]);
    let denied = p.run(&["set", "alice", "shared_token"], Some("replacement"));
    assert!(
        !denied.succeeded()
            && denied.stderr.contains("bob")
            && denied.stderr.contains("gains access"),
        "{}",
        denied.stderr
    );
    assert_eq!(head, p.fixture.git(&["rev-parse", "HEAD"]));
    p.run(
        &["--accept-recipients", "set", "alice", "shared_token"],
        Some("replacement"),
    )
    .expect_success("approved gain");
    assert_eq!(
        p.run(&["get", "alice", "shared_token"], None).stdout,
        b"replacement"
    );
}

#[test]
fn a_signed_driver_leaves_the_merge_for_a_signer() {
    let p = Project::new();
    let file = p.document();
    let f = &p.fixture;
    p.run(&["merge", "--setup"], None)
        .expect_success("install driver");
    f.git(&["add", ".gitattributes"]);
    f.git(&["commit", "-qm", "install driver"]);
    let version = fs::read(f.repo.join(&file)).unwrap();
    let result = p.run(&["merge", "--driver", &file, &file, &file, &file], None);
    assert!(
        !result.succeeded() && result.stderr.contains("safix merge"),
        "{}",
        result.stderr
    );
    assert_eq!(version, fs::read(f.repo.join(&file)).unwrap());
    let branch = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "incoming"]);
    f.make_sops_file(&file, &["api_token"]);
    f.git(&["switch", "-q", branch.trim()]);
    p.set("ours").expect_success("our write");
    merge_incoming(&p);
    let staged = f.git(&["ls-files", "--stage"]);
    let refused = p.run(&["merge", "--theirs-all"], None);
    assert!(
        !refused.succeeded() && refused.stderr.contains(&file),
        "{}",
        refused.stderr
    );
    assert_eq!(staged, f.git(&["ls-files", "--stage"]));
}

#[test]
fn conflicting_ciphertexts_have_two_authenticated_parents() {
    let p = Project::new();
    let branch = p.fixture.git(&["branch", "--show-current"]);
    p.fixture.git(&["switch", "-qc", "incoming"]);
    p.set("incoming").expect_success("incoming write");
    p.fixture.git(&["switch", "-q", branch.trim()]);
    p.set("ours").expect_success("our write");
    merge_incoming(&p);
    let run = p
        .fixture
        .run_env(&["merge"], None, &[("SAFIX_SIGNING_KEY", "/absent/signer")]);
    assert!(
        !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
        "{}",
        run.stderr
    );
    p.run(&["merge", "--theirs-all"], None)
        .expect_success("signed merge");
    let path = safix_core::signing::statement_path(&p.document());
    let statement =
        safix_core::signing::Statement::parse(&fs::read(p.fixture.repo.join(path)).unwrap())
            .unwrap();
    assert_eq!(statement.parents.len(), 2);
    assert_eq!(statement.serial, 3);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"incoming"
    );
}

#[test]
fn vault_relocation_authenticates_the_source_and_signs_the_destination() {
    let p = Project::new();
    let old = p.document();
    let f = &p.fixture;
    f.git(&["init", "-q", "vault"]);
    fs::write(f.repo.join("vault/.gitignore"), ".sops-vault-rules.yaml\n").unwrap();
    f.git(&["-C", "vault", "add", ".gitignore"]);
    f.git(&[
        "-C",
        "vault",
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "initialize",
    ]);
    let toml = f.repo.join("safix.toml");
    let mut declaration = fs::read_to_string(&toml).unwrap();
    writeln!(
        declaration,
        "\n[vault]\nroot = 'vault'\nnaming_key = '{}'",
        "a".repeat(64)
    )
    .unwrap();
    fs::write(toml, declaration).unwrap();
    p.approve_rules();
    let value = fs::read(f.repo.join(&old)).unwrap();
    f.make_sops_file(&old, &["api_token"]);
    assert!(!p.run(&["fix", "--yes"], None).succeeded());
    fs::write(f.repo.join(&old), value).unwrap();
    p.run(&["fix", "--yes"], None)
        .expect_success("vault relocation");
    assert!(!f.repo.join(&old).exists());
    assert!(
        !f.repo
            .join(safix_core::signing::statement_path(&old))
            .exists()
    );
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("read moved value")
            .stdout,
        b"original"
    );
    let staged = f.git(&["-C", "vault", "ls-files"]);
    assert!(staged.contains(".safix/statements/"));
    assert!(!staged.contains("alice"));
}

fn submodule() -> Project {
    let p = Project::new();
    let f = &p.fixture;
    f.git(&["init", "-q", "vault"]);
    f.git(&["-C", "vault", "config", "user.name", "fixture"]);
    f.git(&["-C", "vault", "config", "user.email", "test@example.com"]);
    fs::write(f.repo.join("vault/.gitignore"), ".sops-vault-rules.yaml\n").unwrap();
    f.git(&["-C", "vault", "add", ".gitignore"]);
    f.git(&["-C", "vault", "commit", "-qm", "initialize"]);
    let toml = f.repo.join("safix.toml");
    let mut declaration = fs::read_to_string(&toml).unwrap();
    writeln!(
        declaration,
        "\n[vault]\nroot = 'vault'\nnaming_key = '{}'",
        "a".repeat(64)
    )
    .unwrap();
    fs::write(toml, declaration).unwrap();
    fs::write(
        f.repo.join(".gitmodules"),
        "[submodule \"vault\"]\npath = vault\nurl = ../vault\n",
    )
    .unwrap();
    f.git(&["add", "safix.toml", ".gitmodules", "vault"]);
    f.git(&["commit", "-qm", "declare gitlink"]);
    p.approve_rules();
    p.run(&["fix", "--yes"], None)
        .expect_success("move to submodule");
    p
}

#[test]
fn adopting_and_reviewing_a_detached_submodule_record_its_pointer() {
    let p = submodule();
    let f = &p.fixture;
    f.git(&["-C", "vault", "switch", "--detach"]);
    let recorded = || {
        assert_eq!(
            f.git(&["rev-parse", "HEAD:vault"]),
            f.git(&["-C", "vault", "rev-parse", "HEAD"])
        );
    };
    let statement = f.git(&["-C", "vault", "ls-files", ".safix/statements"]);
    let file = statement
        .trim()
        .strip_prefix(".safix/statements/")
        .unwrap()
        .strip_suffix(".sig")
        .unwrap();
    p.run(&["sign", "--new-roster"], Some("yes\n"))
        .expect_success("new repository");
    recorded();
    p.run(&["sign", &format!("vault/{file}")], Some("yes\n"))
        .expect_success("review vault file");
    recorded();
    let outer = f.git(&["branch", "--show-current"]);
    let original = f.git(&["rev-parse", "HEAD:vault"]);
    f.git(&["switch", "-qc", "work"]);
    p.set("another").expect_success("write in a detached vault");
    recorded();
    f.git(&["switch", "-q", outer.trim()]);
    f.git(&["-C", "vault", "switch", "--detach", original.trim()]);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("return to main")
            .stdout,
        b"original"
    );
}

fn gitlink_conflict(damaged: bool) -> Project {
    let p = submodule();
    let f = &p.fixture;
    let base = f.head();
    let vault = f.git(&["-C", "vault", "rev-parse", "HEAD"]);
    f.git(&["switch", "-qc", "incoming"]);
    f.git(&["-C", "vault", "switch", "-qc", "incoming"]);
    p.set("incoming").expect_success("incoming write");
    if damaged {
        let statement = f.git(&["-C", "vault", "ls-files", ".safix/statements"]);
        fs::remove_file(f.repo.join("vault").join(statement.trim())).unwrap();
        f.git(&["-C", "vault", "commit", "-qam", "remove statement"]);
        f.git(&["commit", "-qm", "move pointer", "--", "vault"]);
    }
    f.git(&["switch", "-qc", "local", &base]);
    f.git(&["-C", "vault", "switch", "-qc", "local", vault.trim()]);
    p.set("local").expect_success("local write");
    merge_incoming(&p);
    p
}

#[test]
fn gitlink_input_is_authenticated_before_git_touches_the_vault() {
    let p = gitlink_conflict(true);
    let f = &p.fixture;
    let before = f.git(&["-C", "vault", "write-tree"]);
    let run = p.run(&["merge", "--theirs-all"], None);
    assert!(
        !run.succeeded() && run.stderr.contains("Unsigned merge input"),
        "{}",
        run.stderr
    );
    assert_eq!(f.git(&["-C", "vault", "status", "--porcelain"]), "");
    assert_eq!(before, f.git(&["-C", "vault", "write-tree"]));
    assert!(!f.repo.join("vault/.git/MERGE_HEAD").exists());
}

#[test]
fn signed_gitlink_merge_preserves_both_histories() {
    let p = gitlink_conflict(false);
    let f = &p.fixture;
    let incoming = f.git(&["rev-parse", ":3:vault"]);
    p.run(&["merge", "--theirs-all"], None)
        .expect_success("select authenticated entry");
    f.git(&["-C", "vault", "commit", "--no-edit"]);
    assert_eq!(incoming, f.git(&["-C", "vault", "rev-parse", "HEAD^2"]));
    f.git(&["add", "vault"]);
    f.git(&["commit", "--no-edit"]);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("read merged value")
            .stdout,
        b"incoming"
    );
}

#[test]
fn recipient_edits_require_review_and_commit_the_signed_roster() {
    let p =
        Project::with_entries("[groups.ops]\nmembers = ['alice']\n[rotation.weekly]\nevery = '7d'");
    let f = &p.fixture;
    let add = ["adduser", "bob", &f.bob, "--yes"];
    let before = f.git(&["rev-parse", "HEAD"]);
    let refused = p.run(&add, None);
    assert!(
        !refused.succeeded() && refused.stderr.contains("roster"),
        "{}",
        refused.stderr
    );
    assert_eq!(before, f.git(&["rev-parse", "HEAD"]));
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    for args in [
        add.as_slice(),
        &["group", "add", "ops", "bob"],
        &["group", "remove", "ops", "bob"],
    ] {
        let mut approved = vec!["--accept-recipients"];
        approved.extend_from_slice(args);
        p.run(&approved, None).expect_success("recipient change");
        let paths = f.paths_in("HEAD");
        for path in ["safix.toml", ".safix/roster"] {
            assert!(paths.iter().any(|p| p == path), "{paths:?}");
        }
        assert_eq!(
            p.run(&["get", "alice", "api_token"], None)
                .expect_success("read after edit")
                .stdout,
            b"original"
        );
    }
    let rotation = ["rotation", "set", "alice", "api_token", "weekly"];
    assert!(!p.run(&rotation, Some("yes\n")).succeeded());
    assert_eq!(f.git(&["status", "--porcelain"]), "");
    p.approve(&rotation);
    assert!(
        f.paths_in("HEAD")
            .iter()
            .any(|p| p == ".safix/declarations")
    );
    p.run(&["check"], None).expect_success("signed policy");
    assert!(!f.paths_in("HEAD").iter().any(|p| p == ".safix/roster"));
    p.run(&["get", "alice", "api_token"], None)
        .expect_success("read after policy edit");
}

#[test]
fn missing_roster_key_refuses_before_scaffolding_or_enrollment() {
    let p = Project::with_entries("[groups.ops]\nmembers = ['alice']");
    let f = &p.fixture;
    fs::remove_file(&p.key).unwrap();
    for args in [
        &["adduser", "bob", &f.bob, "--yes"][..],
        &["enroll", "alice"],
        &["group", "remove", "ops", "alice"],
    ] {
        let run = p.run(args, None);
        assert!(
            !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
            "{}",
            run.stderr
        );
        assert_eq!(f.git(&["status", "--porcelain"]), "");
    }
}

#[test]
fn a_declared_migration_checks_its_target_before_unlocking_the_source() {
    let p = Project::with_entries("COPY = { held_by = 'alice' }");
    let f = &p.fixture;
    let source = f.work.join("source.yaml");
    let file = p.document();
    fs::copy(f.repo.join(&file), &source).unwrap();
    let plan = f.work.join("plan.json");
    let receipt = f.work.join("receipt.json");
    let identity = f.work.join("age-key.txt");
    fs::write(&plan, serde_json::json!({
        "version": 1, "deploymentTarget": "declared", "receipt": receipt,
        "sourceIdentities": {"ageKeyFile": identity}, "targetIdentities": {"ageKeyFile": identity},
        "entries": [{"name": "copy", "recipients": [f.alice], "destination": {"user": "alice"},
                   "source": {"path": source, "format": "yaml", "key": "api_token"}}]
    }).to_string()).unwrap();
    let args = ["migrate", plan.to_str().unwrap()];
    let missing = f.run_env(
        &args,
        None,
        &[
            ("SAFIX_SIGNING_KEY", "/absent/signer"),
            ("SAFIX_NIX", "/absent/nix"),
        ],
    );
    assert!(
        !missing.succeeded()
            && missing.stderr.contains("SAFIX_SIGNING_KEY")
            && !missing.stderr.contains("Reading every source"),
        "{}",
        missing.stderr
    );
    assert!(!receipt.exists());
    p.run(&args, None).expect_success("signed migration");
    assert_eq!(p.run(&["get", "alice", "copy"], None).stdout, b"original");
    fs::remove_file(&receipt).unwrap();
    f.make_sops_file(&file, &["api_token", "copy"]);
    let run = p.run(&args, None);
    assert!(
        !run.succeeded()
            && run.stderr.contains(&file)
            && !run.stderr.contains("Reading every source"),
        "{}",
        run.stderr
    );
    assert!(!receipt.exists());
}

#[test]
fn another_entry_in_an_existing_shared_file_still_needs_approval() {
    let p = Project::new();
    let f = &p.fixture;
    let path = f.repo.join("safix.toml");
    let base = fs::read_to_string(&path).unwrap();
    let grant = "held_by = 'alice', shared_with = ['bob']";
    let first = format!("{base}\n[users.bob]\nrecipient = '{}'\n", f.bob).replace(
        "[profiles.default]",
        &format!("[profiles.default]\nOTHER = {{ {grant} }}"),
    );
    fs::write(&path, &first).unwrap();
    f.git(&["commit", "-qam", "share a different entry"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("roster");
    p.run(
        &["--accept-recipients", "set", "alice", "other"],
        Some("shared"),
    )
    .expect_success("first grant");
    fs::write(&path, first.replace("held_by = \"alice\"", grant)).unwrap();
    f.git(&["commit", "-qam", "move token beside it"]);
    assert_eq!(
        p.run(&["get", "alice", "other"], None)
            .expect_success("neighbour")
            .stdout,
        b"shared"
    );
    let head = f.git(&["rev-parse", "HEAD"]);
    let denied = p.set("replacement");
    assert!(
        !denied.succeeded()
            && denied.stderr.contains("bob")
            && denied.stderr.contains("alice/api_token"),
        "{}",
        denied.stderr
    );
    assert_eq!(head, f.git(&["rev-parse", "HEAD"]));
}

#[test]
fn a_repository_pull_needs_the_signer_even_when_recipients_were_accepted() {
    let p = Project::with_entries(
        r#"
[sops-file.mappings.local]
mode = "sops-file-to-safix"
safix = { user = "alice", name = "api_token" }
sops-file = { file = "outside.yaml", key = "api_token" }
"#,
    );
    let f = &p.fixture;
    fs::copy(f.repo.join(p.document()), f.repo.join("outside.yaml")).unwrap();
    p.set("rotated").expect_success("rotate");
    let denied = p.run(&["--accept-recipients", "sync", "sops-file"], None);
    assert!(
        !denied.succeeded()
            && denied.stderr.contains("outside.yaml")
            && denied.stderr.contains("terminal"),
        "{}",
        denied.stderr
    );
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None).stdout,
        b"rotated"
    );
}

#[test]
fn detached_checkout_remembers_successors_and_refuses_siblings() {
    let p = Project::new();
    let f = &p.fixture;
    let start = f.git(&["rev-parse", "HEAD"]);
    f.git(&["switch", "-qc", "one"]);
    p.set("one").expect_success("one");
    f.git(&["switch", "-qc", "two", start.trim()]);
    p.set("two").expect_success("two");
    let read = ["get", "alice", "api_token"];
    f.git(&["switch", "--detach", "one"]);
    p.run(&read, None).expect_success("detached");
    f.git(&["switch", "--detach", start.trim()]);
    assert!(!p.run(&read, None).succeeded());
    f.git(&["switch", "--detach", "two"]);
    assert!(!p.run(&read, None).succeeded());
}

#[test]
fn an_impossible_serial_in_history_cannot_block_the_next_write() {
    use safix_core::signing::{Author, Roster, Statement, statement_path};
    let p = Project::new();
    let f = &p.fixture;
    let roster = Roster::parse(&fs::read(f.repo.join(".safix/roster")).unwrap()).unwrap();
    let author = Author::probe(std::path::Path::new(&p.key), &roster.signers).unwrap();
    let path = f.repo.join(statement_path(&p.document()));
    let bytes = fs::read(&path).unwrap();
    let mut record = Statement::parse(&bytes).unwrap();
    record.serial = u64::MAX;
    record
        .parents
        .insert(safix_core::digest::sha256_hex(&bytes));
    fs::write(
        &path,
        record.sign(&author, &roster.signers, "internal").unwrap(),
    )
    .unwrap();
    f.git(&["commit", "-qam", "impossible serial"]);
    fs::write(&path, bytes).unwrap();
    f.git(&["commit", "-qam", "restore original"]);
    p.set("replacement").expect_success("replace");
    assert_eq!(
        Statement::parse(&fs::read(path).unwrap()).unwrap().serial,
        2
    );
}

#[test]
fn a_recovery_key_grant_lists_each_file_before_one_decision() {
    let p = Project::with_entries(r#"PAYLOAD = { format = "age", held_by = "alice" }"#);
    let f = &p.fixture;
    p.run(&["set", "alice", "payload"], Some("opaque"))
        .expect_success("raw age");
    let toml = f.repo.join("safix.toml");
    let source = fs::read_to_string(&toml).unwrap();
    fs::write(
        &toml,
        format!(
            "{source}\n[users.alice.recovery_recipients.paper]\nkey = '{}'\n",
            f.bob
        ),
    )
    .unwrap();
    f.git(&["commit", "-qam", "declare recovery"]);
    p.run(&["sign", "--roster"], Some("yes\n"))
        .expect_success("approve recovery");
    let before = f.head();
    let refused = p.run(&["fix", "--yes"], None);
    assert!(!refused.succeeded());
    assert_eq!(f.head(), before);
    let shown = &refused.stderr;
    assert_eq!(shown.matches("Who gains access").count(), 1, "{shown}");
    assert!(
        shown.contains("alice's recovery key paper")
            && shown.contains("2 files:")
            && shown.contains(".age")
            && shown.contains(".yaml"),
        "{shown}"
    );
    p.run(&["--accept-recipients", "fix"], None)
        .expect_success("approved together");
    assert_eq!(f.git(&["rev-parse", "HEAD~1"]).trim(), before.trim());
    let committed = f.paths_in("HEAD").join("\n");
    assert!(
        committed.contains(".sops.yaml")
            && committed.contains(".audience")
            && committed.contains(".sig")
    );
}

#[test]
fn a_fast_forward_and_a_rebase_preserve_the_signed_file_chain() {
    let p = Project::new();
    let f = &p.fixture;
    let branch = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "topic"]);
    f.git(&["commit", "--allow-empty", "-qm", "independent work"]);
    f.git(&["switch", "-q", branch.trim()]);
    p.set("updated").expect_success("update on main");
    f.git(&["switch", "-q", "topic"]);
    f.git(&["rebase", branch.trim()]);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("rebased topic")
            .stdout,
        b"updated"
    );
    p.set("next").expect_success("update after rebase");
    f.git(&["switch", "-q", branch.trim()]);
    f.git(&["merge", "--ff-only", "topic"]);
    assert_eq!(
        p.run(&["get", "alice", "api_token"], None)
            .expect_success("colleague's fast-forward")
            .stdout,
        b"next"
    );
}

#[test]
fn parallel_roster_cannot_restore_a_removed_recipient_on_a_new_branch() {
    let p = Project::new();
    let f = &p.fixture;
    let path = f.repo.join("safix.toml");
    let base = fs::read_to_string(&path).unwrap();
    let with_bob = format!("{base}\n[users.bob]\nrecipient = '{}'\n", f.bob);
    let sign = |text: &str| {
        fs::write(&path, text).unwrap();
        f.git(&["commit", "-qam", "recipient change"]);
        p.run(&["sign", "--roster"], Some("yes\n"))
            .expect_success("roster");
    };
    sign(&with_bob);
    let record = f.repo.join(".git/safix-trust");
    let memory = fs::read(&record).unwrap();
    let initial = f.git(&["branch", "--show-current"]);
    f.git(&["switch", "-qc", "parallel"]);
    let (_, public) = f.signing_key("second");
    sign(&format!(
        "{with_bob}\n[signing.signers.second]\nkey = '{}'\n",
        public.trim()
    ));
    f.git(&["switch", "-q", initial.trim()]);
    fs::write(record, memory).unwrap();
    sign(&base);
    f.git(&["switch", "-qc", "unfamiliar", "parallel"]);
    let run = p.run(&["get", "alice", "api_token"], None);
    assert!(
        !run.succeeded() && run.stderr.contains("roster"),
        "{}",
        run.stderr
    );
}
