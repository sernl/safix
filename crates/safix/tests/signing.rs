//! Signed projects exercise the CLI with throwaway SSH and age identities.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod harness;
use harness::{Fixture, Run};
use std::{fs, process::Command};

struct Project {
    fixture: Fixture,
    key: String,
}
impl Project {
    fn new() -> Self {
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
        let store = self.fixture.pass_env();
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
            .find(|p| p.ends_with(".yaml") && !p.starts_with('.'))
            .unwrap()
            .to_owned()
    }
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

#[test]
fn conflicting_ciphertexts_have_two_authenticated_parents() {
    let p = Project::new();
    let branch = p.fixture.git(&["branch", "--show-current"]);
    p.fixture.git(&["switch", "-qc", "incoming"]);
    p.set("incoming").expect_success("incoming write");
    p.fixture.git(&["switch", "-q", branch.trim()]);
    p.set("ours").expect_success("our write");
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
    declaration.push_str(&format!(
        "\n[vault]\nroot = 'vault'\nnaming_key = '{}'\n",
        "a".repeat(64)
    ));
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
