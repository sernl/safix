//! Signed projects exercise the CLI with throwaway SSH and age identities.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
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
        let key = fixture.work.join("signer");
        let status = Command::new("ssh-keygen")
            .env("HOME", &fixture.work)
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());
        let public = fs::read_to_string(key.with_extension("pub")).unwrap();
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
        project
            .fixture
            .git(&["commit", "-qm", "record policy", "--", ".sops.yaml"]);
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
        env.extend([
            ("SAFIX_SIGNING_KEY", self.key.as_str()),
            ("SAFIX_NIX", "/absent/nix"),
        ]);
        self.fixture.run_env(args, input, &env)
    }
    fn set(&self, value: &str) -> Run {
        self.run(&["set", "alice", "api_token"], Some(value))
    }
    fn add_generator(&self) {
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
    let new_key = p.fixture.work.join("next");
    assert!(
        Command::new("ssh-keygen")
            .env("HOME", &p.fixture.work)
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&new_key)
            .status()
            .unwrap()
            .success()
    );
    let public = fs::read_to_string(new_key.with_extension("pub")).unwrap();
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
    assert!(!p.run(&["get", "alice", "api_token"], None).succeeded());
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
    let public = fs::read_to_string(format!("{}.pub", p.key)).unwrap();
    let pin = safix_core::signing::fingerprint(public.trim()).unwrap();
    let check = p.fixture.run_env(
        &["check"],
        None,
        &[
            ("SAFIX_NIX", "/absent/nix"),
            ("SAFIX_TRUSTED_SIGNERS", &pin),
        ],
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
fn challenge_the_author_before_editing_or_reading_import_input() {
    let p = Project::new();
    fs::remove_file(&p.key).unwrap();
    for args in [
        &["edit", "--allow-disk-staging", "alice", "api_token"][..],
        &["import", "alice", "-"],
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
fn raw_age_and_its_recipient_record_must_both_match() {
    let p = Project::with_entries(r#"PAYLOAD = { format = "age", held_by = "alice" }"#);
    p.run(&["set", "alice", "payload"], Some("opaque"))
        .expect_success("raw age write");
    assert_eq!(p.run(&["get", "alice", "payload"], None).stdout, b"opaque");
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
fn pinned_ci_detects_a_replaced_ciphertext_without_an_identity() {
    let p = Project::new();
    let key = fs::read_to_string(std::path::Path::new(&p.key).with_extension("pub")).unwrap();
    let fingerprint = safix_core::signing::fingerprint(key.trim()).unwrap();
    let env = [
        ("SAFIX_TRUSTED_SIGNERS", fingerprint.as_str()),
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
    p.add_generator();
    let run = p.run(&["generate", "alice", "api_token"], None);
    assert!(
        !run.succeeded() && run.stderr.contains(&path),
        "{}",
        run.stderr
    );
    assert_eq!(head.trim(), p.fixture.git(&["rev-parse", "HEAD~1"]).trim());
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
        .find(|p| p.ends_with(".yaml"))
        .unwrap();
    let out = f.work.join("offline");
    let build = ["bundle", "web", "--output", out.to_str().unwrap()];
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
    for (target, substitution) in [
        (record.as_str(), "forged".to_owned()),
        (".safix/roster", "forged".to_owned()),
        ("safix.toml", toml.replace(&p.fixture.alice, &p.fixture.bob)),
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
fn independent_roster_updates_need_both_parents_and_approval() {
    let p = Project::new();
    let path = p.fixture.repo.join("safix.toml");
    let common = fs::read_to_string(&path).unwrap();
    let trust = p.fixture.repo.join(".git/safix-trust");
    let anchor = fs::read(&trust).unwrap();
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
    // The other writer starts from the same trust anchor, not the incoming branch's tip.
    fs::write(&trust, anchor).unwrap();
    update(&carol);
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
            "[profiles.default]\nSHARED_TOKEN = { held_by = \"alice\", shared_with = [\"bob\"] }",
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
fn conflicting_ciphertexts_have_two_authenticated_parents() {
    let p = Project::new();
    let branch = p.fixture.git(&["branch", "--show-current"]);
    p.fixture.git(&["switch", "-qc", "incoming"]);
    p.set("incoming").expect_success("incoming write");
    p.fixture.git(&["switch", "-q", branch.trim()]);
    p.set("ours").expect_success("our write");
    merge_incoming(&p);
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

fn gitlink_conflict(damaged: bool) -> Project {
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
    p.run(&["fix", "--yes"], None)
        .expect_success("move to submodule");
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
    assert!(f.git(&["-C", "vault", "status", "--porcelain"]).is_empty());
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
    assert!(f.git(&["status", "--porcelain"]).is_empty());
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
    p.run(&["rotation", "set", "alice", "api_token", "weekly"], None)
        .expect_success("rotation");
    assert!(!f.paths_in("HEAD").iter().any(|p| p == ".safix/roster"));
    p.run(&["get", "alice", "api_token"], None)
        .expect_success("read after policy edit");
}

#[test]
fn missing_roster_key_refuses_before_scaffolding_or_enrollment() {
    let p = Project::new();
    let f = &p.fixture;
    fs::remove_file(&p.key).unwrap();
    for args in [
        &["adduser", "bob", &f.bob, "--yes"][..],
        &["enroll", "alice"],
    ] {
        let run = p.run(args, None);
        assert!(
            !run.succeeded() && run.stderr.contains("SAFIX_SIGNING_KEY"),
            "{}",
            run.stderr
        );
        assert!(f.git(&["status", "--porcelain"]).is_empty());
    }
}
