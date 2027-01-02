//! `safix migrate plan`, and the declared entries its plans land in.
//!
//! Each legacy repository here is built from the upstream tool's own documented
//! example, cited where it is built, with every key minted here and every
//! source encrypted by the real `age` or the real `sops`. The rules file and the
//! host configurations are evaluated by the real `nix-instantiate`, over the
//! dummy store so that a build sandbox can run it; a host configuration is a
//! plain attribute set carrying exactly the option values the upstream module
//! defaults to, cited beside each, because evaluating NixOS itself is not
//! possible offline. What a migrated value decrypts to is read back with `age`
//! and with each member's own identity, not through the runtime that wrote it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use harness::{Fixture, Run, mint_classic_identity, mint_identity, recipient_of};
use serde_json::Value;

/// No program by this name exists, so a run over `safix.toml` that evaluated a
/// flake would be refused rather than answered by the suite's stub.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// The store `nix-instantiate` evaluates over: the inputs read files and copy
/// none, so no store is needed, and a build sandbox has none to offer.
const DUMMY_STORE: (&str, &str) = ("NIX_CONFIG", "store = dummy://");

/// A fresh ed25519 SSH key pair: the private key's path and the public key
/// without its comment, which is how agenix's example writes its keys.
fn ssh_key(directory: &Path, name: &str) -> (PathBuf, String) {
    let path = directory.join(name);
    let status = harness::confined("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&path)
        .stdin(Stdio::null())
        .status()
        .expect("ssh-keygen cannot run");
    assert!(status.success(), "ssh-keygen could not mint {name}");
    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    let public = public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    (path, public)
}

/// Encrypt `value` with the real `age` to every recipient, armored if asked.
fn age_encrypt(recipients: &[&str], armor: bool, value: &str, destination: &Path) {
    let mut command = harness::confined("age");
    command.arg("--encrypt");
    if armor {
        command.arg("--armor");
    }
    for recipient in recipients {
        command.arg("--recipient").arg(recipient);
    }
    let mut child = command
        .arg("--output")
        .arg(destination)
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("age cannot run");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success(), "age could not encrypt");
}

/// What `identity` opens `path` to, or `None` when age cannot open it.
fn age_open(identity: &Path, path: &Path) -> Option<String> {
    let output = harness::confined("age")
        .arg("--decrypt")
        .arg("--identity")
        .arg(identity)
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("age cannot run");
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).unwrap())
}

/// The number of recipient stanzas an age file's header carries.
fn stanzas(path: &Path) -> usize {
    let mut file = std::fs::File::open(path).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    String::from_utf8_lossy(&bytes)
        .lines()
        .take_while(|line| !line.starts_with("---"))
        .filter(|line| line.starts_with("-> "))
        .count()
}

/// Encrypt a YAML document with the real `sops` to the given age recipients.
fn sops_encrypt(recipients: &[&str], document: &str, destination: &Path) {
    let plain = destination.with_extension("plain.yaml");
    std::fs::write(&plain, document).unwrap();
    let output = harness::confined(harness::real_sops())
        .arg("--encrypt")
        .arg("--age")
        .arg(recipients.join(","))
        .arg("--input-type")
        .arg("yaml")
        .arg("--output-type")
        .arg("yaml")
        .arg(&plain)
        .env_remove("SOPS_AGE_KEY_FILE")
        .stdin(Stdio::null())
        .output()
        .expect("sops cannot run");
    std::fs::remove_file(&plain).unwrap();
    assert!(
        output.status.success(),
        "sops could not encrypt: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(destination, output.stdout).unwrap();
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

/// A run over `safix.toml`, where nothing may evaluate a flake.
fn declared(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_env(arguments, None, &[NO_NIX, DUMMY_STORE])
}

fn sha256(path: &Path) -> Vec<u8> {
    harness::confined("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum cannot run")
        .stdout
}

/// Copy what a run accepted into the corpus the schema check validates.
fn keep_for_schemas(label: &str, plan: &Path, receipt: &Path) {
    let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") else {
        return;
    };
    for (stem, source) in [("migration-plan", plan), ("migrate-receipt", receipt)] {
        let directory = PathBuf::from(&root).join(stem);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::copy(source, directory.join(format!("migrate-plan-{label}.json"))).unwrap();
    }
}

/// agenix's documented example (ryantm/agenix 60b6a60, `example/secrets.nix`:
/// `secret1`, `secret2`, `-leading-hyphen-filename` and the armored
/// `armored-secret`), with `system1` replaced by a second person so that every
/// audience is people and the declarations fit `safix.toml`.
struct Agenix {
    legacy: PathBuf,
    user1: PathBuf,
    user2: PathBuf,
    subjects: PathBuf,
    out: PathBuf,
}

const AGENIX_VALUES: &[(&str, &str, &str)] = &[
    ("secret1.age", "secret1", "agenix-secret-one"),
    ("secret2.age", "secret2", "agenix-secret-two"),
    (
        "-leading-hyphen-filename.age",
        "leading-hyphen",
        "agenix-leading-hyphen",
    ),
    ("armored-secret.age", "armored-secret", "agenix-armored"),
];

fn agenix(fixture: &Fixture) -> Agenix {
    let legacy = fixture.scratch_dir("legacy-agenix");
    let keys = fixture.scratch_dir("legacy-keys");
    let (user1, public1) = ssh_key(&keys, "user1");
    let (user2, public2) = ssh_key(&keys, "user2");
    std::fs::write(
        legacy.join("secrets.nix"),
        format!(
            "let\n  user1 = \"{public1}\";\n  user2 = \"{public2}\";\nin\n{{\n  \
             \"secret1.age\".publicKeys = [ user1 user2 ];\n  \
             \"secret2.age\".publicKeys = [ user1 ];\n  \
             \"-leading-hyphen-filename.age\".publicKeys = [ user1 user2 ];\n  \
             \"armored-secret.age\" = {{ publicKeys = [ user1 ]; armor = true; }};\n}}\n"
        ),
    )
    .unwrap();
    for (file, _, value) in AGENIX_VALUES {
        let both = [public1.as_str(), public2.as_str()];
        let recipients: &[&str] = if matches!(*file, "secret1.age" | "-leading-hyphen-filename.age")
        {
            &both
        } else {
            &both[..1]
        };
        age_encrypt(
            recipients,
            *file == "armored-secret.age",
            value,
            &legacy.join(file),
        );
    }
    let subjects = keys.join("subjects.toml");
    std::fs::write(
        &subjects,
        format!("[users.user1]\nkeys = [\"{public1}\"]\n\n[users.user2]\nkeys = [\"{public2}\"]\n"),
    )
    .unwrap();
    Agenix {
        legacy,
        user1,
        user2,
        subjects,
        out: fixture.scratch_dir("plan"),
    }
}

impl Agenix {
    fn generate(&self, fixture: &Fixture, extra: &[&str]) -> Run {
        let rules = self.legacy.join("secrets.nix");
        let mut arguments = vec![
            "migrate",
            "plan",
            "--from",
            "agenix",
            "--rules",
            rules.to_str().unwrap(),
            "--subjects",
            self.subjects.to_str().unwrap(),
            "--source-identity",
            self.user1.to_str().unwrap(),
            "--out",
            self.out.to_str().unwrap(),
        ];
        arguments.extend_from_slice(extra);
        declared(fixture, &arguments)
    }
}

#[test]
fn an_agenix_rules_file_lands_in_declared_entries_each_audience_opens() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    let before: Vec<Vec<u8>> = AGENIX_VALUES
        .iter()
        .map(|(file, _, _)| sha256(&legacy.legacy.join(file)))
        .collect();

    let unnamed = legacy.generate(&fixture, &[]);
    let unnamed = unnamed.expect_refusal("a file name safix cannot declare is refused");
    assert!(
        unnamed
            .combined()
            .contains("--rename '-leading-hyphen-filename.age=<name>'"),
        "the refusal names the rename that fixes it: {}",
        unnamed.combined()
    );
    assert_eq!(
        std::fs::read_dir(&legacy.out).unwrap().count(),
        0,
        "a refused generation writes nothing"
    );

    let generated = legacy
        .generate(
            &fixture,
            &["--rename", "-leading-hyphen-filename.age=leading-hyphen"],
        )
        .expect_success("the rules file generates a plan");
    harness::remove_written(
        &std::fs::read_to_string(legacy.out.join("declarations.nix")).unwrap(),
        "user2",
        "user1",
        "",
    );
    let report = generated.combined();
    assert!(
        report.contains("armor = true is not carried"),
        "what is not carried is reported: {report}"
    );
    let plan_path = legacy.out.join("plan.json");
    let plan: Value = serde_json::from_slice(&std::fs::read(&plan_path).unwrap()).unwrap();
    assert_eq!(plan["deploymentTarget"], "declared");
    assert!(plan.get("deploymentOutput").is_none());
    let user1 = std::fs::canonicalize(&legacy.user1).unwrap();
    assert_eq!(
        plan["sourceIdentities"]["ageSshKeyPaths"][0],
        user1.to_str().unwrap(),
        "an identity is written absolute"
    );

    std::fs::copy(
        legacy.out.join("declarations.toml"),
        fixture.repo.join("safix.toml"),
    )
    .unwrap();
    commit(&fixture, "declare the migrated entries");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let head = fixture.git(&["rev-parse", "HEAD"]);

    declared(&fixture, &["migrate", plan_path.to_str().unwrap()])
        .expect_success("the generated plan migrates")
        .says("4 entries written into their declared placements");
    assert_ne!(fixture.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(
        fixture.git(&["log", "-1", "--format=%s"]).trim(),
        "chore(safix): migrate 4 entries from plan.json"
    );
    assert_eq!(
        fixture
            .git(&["rev-list", "--count", &format!("{}..HEAD", head.trim())])
            .trim(),
        "1",
        "the whole migration is one commit"
    );
    assert_eq!(fixture.git(&["status", "--porcelain"]).trim(), "");
    declared(&fixture, &["check"]).expect_success("the migrated tree has no drift");

    let receipt_path = legacy.out.join("receipt.json");
    let receipt: Value = serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
    let audience = |name: &str| -> Vec<&Path> {
        match name {
            "secret1" | "leading-hyphen" => vec![legacy.user1.as_path(), legacy.user2.as_path()],
            _ => vec![legacy.user1.as_path()],
        }
    };
    for (_, name, value) in AGENIX_VALUES {
        let entry = receipt["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == *name)
            .unwrap_or_else(|| panic!("the receipt names {name}"));
        assert_eq!(entry["outcome"], "migrated");
        assert_eq!(entry["destination"]["user"], "user1");
        let file = fixture
            .repo
            .join(entry["destination"]["file"].as_str().unwrap());
        let members = audience(name);
        assert_eq!(
            stanzas(&file),
            members.len(),
            "{name} is wrapped to its audience alone"
        );
        for identity in [legacy.user1.as_path(), legacy.user2.as_path()] {
            let opened = age_open(identity, &file);
            if members.contains(&identity) {
                assert_eq!(opened.as_deref(), Some(*value), "{name} opens to its value");
            } else {
                assert_eq!(opened, None, "{name} does not open for a non-member");
            }
        }
    }
    for ((file, _, _), digest) in AGENIX_VALUES.iter().zip(&before) {
        assert_eq!(
            &sha256(&legacy.legacy.join(file)),
            digest,
            "{file} is retained unchanged"
        );
    }

    let again = declared(&fixture, &["migrate", plan_path.to_str().unwrap()]);
    again.expect_refusal("a completed plan is not run twice");
    keep_for_schemas("agenix", &plan_path, &receipt_path);
}

#[test]
fn a_candidate_the_target_cannot_open_lands_nothing() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    let stranger = fixture.scratch_dir("stranger").join("identity.txt");
    mint_identity(&stranger);
    legacy
        .generate(
            &fixture,
            &[
                "--rename",
                "-leading-hyphen-filename.age=leading-hyphen",
                "--target-identity",
                stranger.to_str().unwrap(),
            ],
        )
        .expect_success("a plan with a target identity outside every audience");
    std::fs::copy(
        legacy.out.join("declarations.toml"),
        fixture.repo.join("safix.toml"),
    )
    .unwrap();
    commit(&fixture, "declare the migrated entries");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let head = fixture.git(&["rev-parse", "HEAD"]);

    let plan = legacy.out.join("plan.json");
    declared(&fixture, &["migrate", plan.to_str().unwrap()])
        .expect_refusal("a write the target identities cannot read back is refused");
    assert_eq!(
        fixture.git(&["rev-parse", "HEAD"]),
        head,
        "nothing is committed"
    );
    assert!(
        fixture
            .git(&["status", "--porcelain", "--untracked-files=all"])
            .trim()
            .is_empty(),
        "nothing is left in the tree: {}",
        fixture.git(&["status", "--porcelain", "--untracked-files=all"])
    );
    assert!(
        !legacy.out.join("receipt.json").exists(),
        "no receipt is published"
    );
}

#[test]
fn a_key_no_subject_names_is_refused_with_the_secrets_naming_it() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    std::fs::write(&legacy.subjects, "").unwrap();
    let refused = legacy.generate(
        &fixture,
        &["--rename", "-leading-hyphen-filename.age=leading-hyphen"],
    );
    let refused = refused.expect_refusal("an unnamed key is refused");
    let text = refused.combined();
    assert!(text.contains("does not guess whose a key is"), "{text}");
    let unknown_line = text
        .lines()
        .find(|line| line.contains("(used by"))
        .unwrap_or_else(|| panic!("each unknown key is listed with its secrets: {text}"));
    assert!(unknown_line.contains("secret1.age"), "{text}");
    assert_eq!(std::fs::read_dir(&legacy.out).unwrap().count(), 0);
}

#[test]
fn a_rules_file_reading_outside_its_repository_is_refused() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    let outside = fixture.scratch_dir("outside-the-rules").join("keys.nix");
    std::fs::write(&outside, "{ }\n").unwrap();
    // A repository of its own, so the rules may read under it and no further.
    let status = harness::confined("git")
        .args(["init", "-q"])
        .arg(&legacy.legacy)
        .status()
        .unwrap();
    assert!(status.success());
    let rules = legacy.legacy.join("secrets.nix");
    let text = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(
        &rules,
        format!(
            "let outside = import {}; in builtins.seq outside ({text})",
            outside.display()
        ),
    )
    .unwrap();
    let refused = legacy.generate(
        &fixture,
        &["--rename", "-leading-hyphen-filename.age=leading-hyphen"],
    );
    let refused = refused.expect_refusal("a rules file reading outside its repository is refused");
    let text = refused.combined();
    assert!(
        text.contains("forbidden in restricted mode"),
        "nix's own diagnosis is shown: {text}"
    );
    assert!(
        text.contains("nix could not evaluate the rules file"),
        "{text}"
    );
    assert_eq!(std::fs::read_dir(&legacy.out).unwrap().count(), 0);
}

#[test]
fn a_declaration_wider_than_the_plan_is_refused_at_migrate_time() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    legacy
        .generate(
            &fixture,
            &["--rename", "-leading-hyphen-filename.age=leading-hyphen"],
        )
        .expect_success("the rules file generates a plan");
    let declarations = std::fs::read_to_string(legacy.out.join("declarations.toml")).unwrap();
    let widened = declarations.replace(
        "secret2 = { format = \"age\", held_by = \"user1\" }",
        "secret2 = { format = \"age\", held_by = \"user1\", shared_with = [\"user2\"] }",
    );
    assert_ne!(
        widened, declarations,
        "the declaration of secret2 is the one the generator wrote"
    );
    std::fs::write(fixture.repo.join("safix.toml"), widened).unwrap();
    commit(&fixture, "declare secret2 wider than agenix encrypted it");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let user2 = std::fs::read_to_string(legacy.user2.with_extension("pub")).unwrap();
    let user2: String = user2
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let refused = declared(
        &fixture,
        &["migrate", legacy.out.join("plan.json").to_str().unwrap()],
    );
    let refused = refused.expect_refusal("a declared audience the plan does not state is refused");
    let text = refused.combined();
    assert!(text.contains("secret2"), "{text}");
    assert!(
        text.contains(&user2),
        "the refusal names the key the declarations add: {text}"
    );
    assert_eq!(
        fixture.git(&["rev-parse", "HEAD"]),
        head,
        "nothing is committed"
    );
    assert_eq!(
        fixture
            .git(&["status", "--porcelain", "--untracked-files=all"])
            .trim(),
        ""
    );
}

/// A plan entry the declarations make a public output is refused with its file
/// and the command that mints it, and nothing lands.
#[test]
fn a_plan_naming_a_public_output_is_refused() {
    let fixture = Fixture::new();
    let legacy = agenix(&fixture);
    legacy
        .generate(
            &fixture,
            &["--rename", "-leading-hyphen-filename.age=leading-hyphen"],
        )
        .expect_success("the rules file generates a plan");
    let declarations = std::fs::read_to_string(legacy.out.join("declarations.toml")).unwrap();
    let minted = declarations.replace(
        "secret2 = { format = \"age\", held_by = \"user1\" }",
        "secret2 = { held_by = \"user1\" }\n\
         signing = { held_by = \"user1\", type = \"ssh_private_key\", generate = { files = { secret2 = { output = \"public\", secret = false } } } }",
    );
    assert_ne!(minted, declarations);
    std::fs::write(fixture.repo.join("safix.toml"), minted).unwrap();
    commit(&fixture, "declare secret2 as a public output");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let head = fixture.git(&["rev-parse", "HEAD"]);

    let refused = declared(
        &fixture,
        &["migrate", legacy.out.join("plan.json").to_str().unwrap()],
    );
    let refused = refused.expect_refusal("a public output takes no migrated value");
    refused.says("public/safix/users/user1/secret2/value");
    refused.says("safix generate user1 signing");
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]), head);
}

/// One agenix secret as `modules/age.nix` (agenix 60b6a60, lines 177-232)
/// evaluates it with the defaults left: path under `secretsDir`, mode `0400`,
/// owner `0`, the owner's group or `0`, a symlink.
const AGE_SECRET: &str = "secret = name: attrs: { inherit name; enable = true; \
     path = \"/run/agenix/${name}\"; mode = \"0400\"; owner = \"0\"; group = \"0\"; \
     symlink = true; } // attrs;";

#[test]
fn an_agenix_host_configuration_names_places_and_grants_its_entries() {
    let fixture = Fixture::new();
    let legacy = fixture.scratch_dir("legacy-hosts");
    let keys = fixture.scratch_dir("legacy-host-keys");
    let (user1, public1) = ssh_key(&keys, "user1");
    let (_, system1) = ssh_key(&keys, "system1");
    // agenix's own example rules (`example/secrets.nix`), user1 and system1.
    std::fs::write(
        legacy.join("secrets.nix"),
        format!(
            "let user1 = \"{public1}\"; system1 = \"{system1}\"; in {{\n  \
             \"secret1.age\".publicKeys = [ user1 system1 ];\n  \
             \"passwordfile-user1.age\".publicKeys = [ user1 system1 ];\n}}\n"
        ),
    )
    .unwrap();
    age_encrypt(
        &[&public1, &system1],
        false,
        "named-owner-value",
        &legacy.join("secret1.age"),
    );
    age_encrypt(
        &[&public1, &system1],
        false,
        "hashed-password",
        &legacy.join("passwordfile-user1.age"),
    );
    // system1's `age.secrets` from agenix's `test/integration.nix`: a disabled
    // secret, `passwordfile-user1`, and `named-owner` reading `secret1.age`
    // owned by getpsyched, whose primary group is `users`.
    std::fs::write(
        legacy.join("hosts.nix"),
        format!(
            "let {AGE_SECRET} in {{\n  system1.config.age = {{\n    secretsDir = \"/run/agenix\";\n    secrets = {{\n      \
             disabled = {{ name = \"disabled\"; enable = false; }};\n      \
             passwordfile-user1 = secret \"passwordfile-user1\" {{ file = ./passwordfile-user1.age; symlink = false; }};\n      \
         named-owner = secret \"named-owner\" {{ file = ./secret1.age; path = \"/srv/token\"; owner = \"getpsyched\"; group = \"users\"; }};\n    \
             }};\n  }};\n}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        keys.join("subjects.toml"),
        format!(
            "[users.user1]\nkeys = [\"{public1}\"]\n\n[machines.system1]\nkey = \"{system1}\"\n"
        ),
    )
    .unwrap();
    let out = fixture.scratch_dir("host-plan");
    let generated = declared(
        &fixture,
        &[
            "migrate",
            "plan",
            "--from",
            "agenix",
            "--rules",
            legacy.join("secrets.nix").to_str().unwrap(),
            "--hosts",
            legacy.join("hosts.nix").to_str().unwrap(),
            "--subjects",
            keys.join("subjects.toml").to_str().unwrap(),
            "--source-identity",
            user1.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
    )
    .expect_success("the hosts and the rules generate a plan");
    assert!(generated.combined().contains("declarations.toml"));
    let declared =
        safix_core::declaration_file::load(&out.join("declarations.toml"), &out).unwrap();
    let view = safix_core::declaration_file::resolve(&declared).unwrap();
    let placements = view.json(safix_core::nix::Attribute::Placements);
    let file = placements["user1"]["named-owner"]["file"].as_str().unwrap();
    assert_eq!(
        view.json(safix_core::nix::Attribute::Audiences)[file]["recipients"],
        serde_json::json!([system1, public1])
    );
    std::fs::copy(out.join("declarations.toml"), out.join("safix.toml")).unwrap();
    let installed = safix_core::declaration_file::resolve_machine(&out, "system1", None).unwrap();
    let token = installed
        .secrets
        .iter()
        .find(|s| s.name == "named-owner")
        .unwrap();
    assert_eq!(token.owner.as_deref(), Some("getpsyched"));
    assert_eq!(token.path, "/srv/token");
    let nix = std::fs::read_to_string(out.join("declarations.nix")).unwrap();
    for expected in [
        "flake.safix.users.user1 = {",
        "private.named-owner = {",
        "owner = \"getpsyched\";",
        "group = \"users\";",
        "private.passwordfile-user1 = {",
        "delivery = \"copy\";",
        "sharedWith.system1 = {",
        &format!("flake.safix.machines.system1.recipient = \"{system1}\";"),
    ] {
        assert!(
            nix.contains(expected),
            "declarations.nix holds {expected}:\n{nix}"
        );
    }
    assert!(
        !nix.contains("disabled"),
        "a disabled secret is not migrated:\n{nix}"
    );
    assert!(
        nix.contains("path = _: \"/srv/token\";") && !nix.contains("/run/agenix"),
        "only the explicit path is carried:\n{nix}"
    );
    let plan: Value =
        serde_json::from_slice(&std::fs::read(out.join("plan.json")).unwrap()).unwrap();
    let mut names: Vec<&str> = plan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["named-owner", "passwordfile-user1"],
        "the two enabled secrets the rules name, and no other"
    );
    let parsed = harness::confined("nix-instantiate")
        .args(["--store", "dummy://", "--parse"])
        .arg(out.join("declarations.nix"))
        .output()
        .unwrap();
    assert!(
        parsed.status.success(),
        "declarations.nix is nix: {}",
        String::from_utf8_lossy(&parsed.stderr)
    );
}

/// agenix-rekey's documented example (oddlama/agenix-rekey 11b98ab,
/// `examples/simple/flake.nix`: host1, `storageMode = "local"`, a
/// `localStorageDir` per host, `root-pw-hash.rekeyFile`), with the master
/// identity an age identity file in place of the example's `YubiKey`, which this
/// suite cannot hold, and with a generated secret and an intermediary one
/// added. Every secret carries the values `modules/agenix-rekey.nix` lines
/// 355-440 default to.
#[test]
fn agenix_rekey_sources_land_for_the_holder_and_the_host() {
    let mut fixture = Fixture::new();
    let legacy = fixture.scratch_dir("legacy-rekey");
    let host_identity = legacy.join("host1-identity.txt");
    mint_identity(&host_identity);
    let host1 = recipient_of(&host_identity);
    let stranger = legacy.join("stranger.txt");
    mint_identity(&stranger);
    let master = harness_key_file(&fixture);
    std::fs::copy(&master, legacy.join("master-identity.txt")).unwrap();
    age_encrypt(
        &[&fixture.alice],
        false,
        "$y$root-hash",
        &legacy.join("root-pw-hash.age"),
    );
    age_encrypt(
        &[&fixture.alice],
        false,
        "wifi-generated-value",
        &legacy.join("wifi.age"),
    );
    age_encrypt(
        &[&fixture.alice],
        false,
        "only-for-the-repository",
        &legacy.join("ca-key.age"),
    );
    std::fs::write(
        legacy.join("hosts.nix"),
        format!(
            "let\n  {AGE_SECRET}\n  rekeyed = name: attrs: secret name ({{ intermediary = false; generator = null; }} // attrs);\nin {{\n  \
             host1.config.age = {{\n    secretsDir = \"/run/agenix\";\n    rekey = {{\n      \
             hostPubkey = \"{host1}\";\n      \
             masterIdentities = [ {{ identity = ./master-identity.txt; pubkey = null; }} ];\n      \
             extraEncryptionPubkeys = [ ];\n      storageMode = \"local\";\n      \
             localStorageDir = ./secrets/rekeyed/host1;\n      cacheDir = \"/tmp/agenix-rekey.\\\"$UID\\\"\";\n    }};\n    \
             secrets = {{\n      \
             root-pw-hash = rekeyed \"root-pw-hash\" {{ rekeyFile = ./root-pw-hash.age; }};\n      \
             wifi = rekeyed \"wifi\" {{ rekeyFile = ./wifi.age; mode = \"0440\"; group = \"wpa\"; \
             generator = {{ script = \"alnum\"; dependencies = [ ]; tags = [ \"wifi\" ]; }}; }};\n      \
             ca-key = rekeyed \"ca-key\" {{ rekeyFile = ./ca-key.age; intermediary = true; }};\n    \
             }};\n  }};\n}}\n"
        ),
    )
    .unwrap();
    let out = fixture.scratch_dir("rekey-plan");
    let generated = fixture.run_env(
        &[
            "migrate",
            "plan",
            "--from",
            "agenix-rekey",
            "--hosts",
            legacy.join("hosts.nix").to_str().unwrap(),
            "--holder",
            "alice",
            "--out",
            out.to_str().unwrap(),
        ],
        None,
        &[DUMMY_STORE],
    );
    let generated = generated.expect_success("the hosts generate a plan");
    let report = generated.combined();
    for expected in [
        "storageMode = \"local\"",
        "are not migrated, and are not deleted",
        "intermediary on host1",
    ] {
        assert!(
            report.contains(expected),
            "the report says {expected}: {report}"
        );
    }
    let nix = std::fs::read_to_string(out.join("declarations.nix")).unwrap();
    for expected in [
        "private.wifi = {",
        "type = \"password\";",
        "options.length = 48;",
        "options.charset = \"alphanumeric\";",
        "tags = [ \"wifi\" ];",
        "intermediary = true;",
        "mode = \"0440\";",
        "group = \"wpa\";",
        "sharedWith.host1 = {",
        &format!("flake.safix.machines.host1.recipient = \"{host1}\";"),
    ] {
        assert!(
            nix.contains(expected),
            "declarations.nix holds {expected}:\n{nix}"
        );
    }
    let plan_path = out.join("plan.json");
    let plan: Value = serde_json::from_slice(&std::fs::read(&plan_path).unwrap()).unwrap();
    let recipients = |name: &str| -> Vec<String> {
        let entry = plan["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        let mut keys: Vec<String> = entry["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key.as_str().unwrap().to_owned())
            .collect();
        keys.sort();
        keys
    };
    let mut with_host = vec![fixture.alice.clone(), host1.clone()];
    with_host.sort();
    assert_eq!(recipients("root-pw-hash"), with_host);
    assert_eq!(
        recipients("ca-key"),
        vec![fixture.alice.clone()],
        "an intermediary is the holder's alone"
    );

    // The declarations above, as the suite's projection stands for them.
    let shared = "secrets/safix/shared/alice,host1";
    fixture.declare_machine("host1", Some(&host1));
    for (name, file) in [
        ("root-pw-hash", format!("{shared}/root-pw-hash.age")),
        ("wifi", format!("{shared}/wifi.age")),
        ("ca-key", "secrets/safix/users/alice/ca-key.age".to_owned()),
    ] {
        fixture.seed_vault_placement("alice", name, harness_placement(&file, name));
    }
    fixture.set_audience(
        &format!("{shared}/root-pw-hash.age"),
        &["alice", "host1"],
        &[&fixture.alice.clone(), &host1],
    );
    fixture.set_audience(
        &format!("{shared}/wifi.age"),
        &["alice", "host1"],
        &[&fixture.alice.clone(), &host1],
    );
    fixture.set_audience(
        "secrets/safix/users/alice/ca-key.age",
        &["alice"],
        &[&fixture.alice.clone()],
    );
    fixture
        .run(&["migrate", plan_path.to_str().unwrap()])
        .expect_success("the generated plan migrates")
        .says("3 entries written into their declared placements");
    for (file, value, host_opens) in [
        (format!("{shared}/root-pw-hash.age"), "$y$root-hash", true),
        (format!("{shared}/wifi.age"), "wifi-generated-value", true),
        (
            "secrets/safix/users/alice/ca-key.age".to_owned(),
            "only-for-the-repository",
            false,
        ),
    ] {
        let path = fixture.repo.join(&file);
        assert_eq!(
            age_open(&master, &path).as_deref(),
            Some(value),
            "{file} opens for alice"
        );
        assert_eq!(
            age_open(&host_identity, &path).as_deref(),
            host_opens.then_some(value),
            "{file} opens for host1 exactly when it is granted"
        );
        assert_eq!(
            age_open(&stranger, &path),
            None,
            "{file} does not open for a stranger"
        );
    }
    keep_for_schemas("agenix-rekey", &plan_path, &out.join("receipt.json"));
}

/// The fixture's own identity file, alice's.
fn harness_key_file(fixture: &Fixture) -> PathBuf {
    fixture.work.join("age-key.txt")
}

/// A private raw-age placement, in the shape the suite's projection serves.
fn harness_placement(file: &str, name: &str) -> Value {
    serde_json::json!({
        "file": file, "format": "age", "key": "", "origin": "private",
        "owner": "alice", "shared": false, "generator": null, "public": null,
        "definitionRecord": format!("state/safix/definitions/alice/{name}"),
        "logicalFile": null, "logicalKey": null,
        "logicalPublic": null, "logicalRecord": null,
        "stampRecord": format!("state/safix/definitions/alice/{name}.stamps"),
        "logicalStamp": null,
        "rotation": null,
    })
}

/// sops-nix's documented example (Mic92/sops-nix 031cadb, README lines
/// 242-320 and 389-400): a `.sops.yaml` with the anchors `&admin_alice`,
/// `&admin_bob`, `&server_azmidi` and `&server_nosaxa`, and a secrets file
/// holding `example-key` and the nested `myservice/my_subdir/my_secret`. Both
/// admins are age keys here, where the README makes alice a PGP key, and the
/// file is encrypted to the two admins alone, so that the declarations fit
/// `safix.toml`. Each secret carries the values `modules/sops/common.nix`
/// lines 41-161 default to.
#[test]
fn sops_nix_secrets_land_with_the_audience_their_metadata_names() {
    let fixture = Fixture::new();
    let legacy = fixture.scratch_dir("legacy-sops");
    std::fs::create_dir_all(legacy.join("secrets")).unwrap();
    let alice_identity = legacy.join("admin-alice.txt");
    let bob_identity = legacy.join("admin-bob.txt");
    let nosaxa_identity = legacy.join("server-nosaxa.txt");
    for identity in [&alice_identity, &bob_identity, &nosaxa_identity] {
        mint_identity(identity);
    }
    let (alice, bob, nosaxa) = (
        recipient_of(&alice_identity),
        recipient_of(&bob_identity),
        recipient_of(&nosaxa_identity),
    );
    std::fs::write(
        legacy.join(".sops.yaml"),
        format!(
            "keys:\n  - &admin_alice {alice}\n  - &admin_bob {bob}\n  - &server_nosaxa {nosaxa}\n\
             creation_rules:\n  - path_regex: secrets/[^/]+\\.yaml$\n    key_groups:\n    - age:\n      - *admin_alice\n      - *admin_bob\n"
        ),
    )
    .unwrap();
    sops_encrypt(
        &[&alice, &bob],
        "example-key: example-value\nmyservice:\n  my_subdir:\n    my_secret: password1\n",
        &legacy.join("secrets/example.yaml"),
    );
    let sops_secret = |name: &str, extra: &str| {
        format!(
            "{{ name = \"{name}\"; key = \"{name}\"; sopsFile = ./secrets/example.yaml; format = \"yaml\"; \
             path = \"/run/secrets/{name}\"; mode = \"0400\"; owner = null; group = null; uid = 0; gid = 0; \
             restartUnits = [ ]; reloadUnits = [ ]; neededForUsers = false; }} // {{ {extra} }}"
        )
    };
    std::fs::write(
        legacy.join("hosts.nix"),
        format!(
            "{{\n  nosaxa.config.sops = {{\n    templates = {{ }};\n    secrets = {{\n      \
             example-key = {};\n      \"myservice/my_subdir/my_secret\" = {};\n    }};\n  }};\n}}\n",
            sops_secret("example-key", ""),
            sops_secret(
                "myservice/my_subdir/my_secret",
                "owner = \"admin\"; group = \"admin\"; restartUnits = [ \"myservice.service\" ];"
            ),
        ),
    )
    .unwrap();
    let out = fixture.scratch_dir("sops-plan");
    let subjects = legacy.join("subjects.toml");
    let arguments = |subjects: &Path, rename: bool| -> Vec<String> {
        let mut words: Vec<String> = [
            "migrate",
            "plan",
            "--from",
            "sops-nix",
            "--hosts",
            legacy.join("hosts.nix").to_str().unwrap(),
            "--sops-config",
            legacy.join(".sops.yaml").to_str().unwrap(),
            "--subjects",
            subjects.to_str().unwrap(),
            "--source-identity",
            alice_identity.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
        if rename {
            words.push("--rename".into());
            words.push("example.yaml#myservice/my_subdir/my_secret=my-secret".into());
        }
        words
    };
    std::fs::write(&subjects, format!("[users.alice]\nkeys = [\"{alice}\"]\n")).unwrap();
    let words = arguments(&subjects, true);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let unknown = declared(&fixture, &words);
    let unknown = unknown.expect_refusal("bob's key is named by nothing");
    assert!(
        unknown.combined().contains(&format!(
            "&admin_bob in {}",
            legacy.join(".sops.yaml").display()
        )),
        "the refusal names the anchor the key has in .sops.yaml: {}",
        unknown.combined()
    );

    std::fs::write(
        &subjects,
        format!("[users.alice]\nkeys = [\"{alice}\"]\n\n[users.bob]\nkeys = [\"{bob}\"]\n"),
    )
    .unwrap();
    let words = arguments(&subjects, false);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let unrenamed = declared(&fixture, &words);
    let unrenamed = unrenamed.expect_refusal("a slash is not in safix's name alphabet");
    assert!(
        unrenamed
            .combined()
            .contains("--rename 'example.yaml#myservice/my_subdir/my_secret=<name>'"),
        "{}",
        unrenamed.combined()
    );

    let words = arguments(&subjects, true);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    declared(&fixture, &words).expect_success("the sops-nix configuration generates a plan");
    let toml = std::fs::read_to_string(out.join("declarations.toml")).unwrap();
    assert!(
        toml.contains(
            "my-secret = { format = \"yaml\", held_by = \"alice\", shared_with = [\"bob\"], owner = \"admin\", group = \"admin\", restart_units = [\"myservice.service\"] }"
        ),
        "{toml}"
    );
    std::fs::copy(
        out.join("declarations.toml"),
        fixture.repo.join("safix.toml"),
    )
    .unwrap();
    commit(&fixture, "declare the migrated entries");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let plan_path = out.join("plan.json");
    declared(&fixture, &["migrate", plan_path.to_str().unwrap()])
        .expect_success("the generated plan migrates")
        .says("2 entries written into their declared placements");
    declared(&fixture, &["check"]).expect_success("the migrated tree has no drift");

    let receipt_path = out.join("receipt.json");
    let receipt: Value = serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
    for (name, value) in [("example-key", "example-value"), ("my-secret", "password1")] {
        let entry = receipt["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        let file = fixture
            .repo
            .join(entry["destination"]["file"].as_str().unwrap());
        let key = entry["destination"]["key"].as_str().unwrap();
        for (identity, opens) in [
            (&alice_identity, true),
            (&bob_identity, true),
            (&nosaxa_identity, false),
        ] {
            let output = harness::confined(harness::real_sops())
                .arg("--decrypt")
                .arg("--extract")
                .arg(format!("[\"{key}\"]"))
                .arg(&file)
                .env("SOPS_AGE_KEY_FILE", identity)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            if opens {
                assert!(
                    output.status.success(),
                    "{name} opens for {}",
                    identity.display()
                );
                assert_eq!(String::from_utf8(output.stdout).unwrap(), value);
            } else {
                assert!(!output.status.success(), "{name} does not open for nosaxa");
            }
        }
    }
    keep_for_schemas("sops-nix", &plan_path, &receipt_path);
}

/// An age identity protected by a passphrase, made by the real `age -p` on a
/// terminal of the test's own, since age reads a passphrase from nowhere else.
fn passphrase_identity(fixture: &Fixture, plain: &Path, protected: &Path, passphrase: &str) {
    let master = harness::terminal_master();
    let name = rustix::pty::ptsname(&master, Vec::new()).unwrap();
    let slave =
        harness::open_without_claiming(Path::new(&*String::from_utf8_lossy(name.as_bytes())));
    let age = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("age"))
        .find(|candidate| candidate.is_file())
        .expect("age is on PATH");
    let mut child = harness::confined(harness::safix())
        .arg(safix_core::enroll::pty::SESSION_WORD)
        .arg("--")
        .arg(age)
        .arg("--passphrase")
        .arg("--output")
        .arg(protected)
        .arg(plain)
        .current_dir(&fixture.work)
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::null())
        .stderr(Stdio::from(slave))
        .spawn()
        .unwrap();
    let mut terminal = std::fs::File::from(master.try_clone().unwrap());
    terminal
        .write_all(format!("{passphrase}\n{passphrase}\n").as_bytes())
        .unwrap();
    let reader = std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        while let Ok(read) = rustix::io::read(&master, &mut buffer) {
            if read == 0 {
                break;
            }
        }
    });
    assert!(
        child.wait().unwrap().success(),
        "age could not protect the identity"
    );
    drop(terminal);
    let _ = reader.join();
}

#[test]
fn a_passphrase_protected_source_identity_is_asked_for_once_and_left_nowhere() {
    let fixture = Fixture::new();
    let legacy = fixture.scratch_dir("legacy-passphrase");
    let plain = legacy.join("identity.txt");
    mint_identity(&plain);
    let recipient = recipient_of(&plain);
    let protected = legacy.join("identity.age");
    passphrase_identity(&fixture, &plain, &protected, "correct horse battery");
    let kept = fixture.scratch_dir("kept").join("identity.txt");
    std::fs::rename(&plain, &kept).unwrap();
    std::fs::write(
        legacy.join("secrets.nix"),
        format!("{{ \"token.age\".publicKeys = [ \"{recipient}\" ]; }}\n"),
    )
    .unwrap();
    age_encrypt(
        &[&recipient],
        false,
        "token-behind-a-passphrase",
        &legacy.join("token.age"),
    );
    std::fs::write(
        legacy.join("subjects.toml"),
        format!("[users.alice]\nkeys = [\"{recipient}\"]\n"),
    )
    .unwrap();
    let out = fixture.scratch_dir("passphrase-plan");
    declared(
        &fixture,
        &[
            "migrate",
            "plan",
            "--from",
            "agenix",
            "--rules",
            legacy.join("secrets.nix").to_str().unwrap(),
            "--subjects",
            legacy.join("subjects.toml").to_str().unwrap(),
            "--source-identity",
            protected.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
    )
    .expect_success("a protected identity generates a plan without being opened");
    std::fs::copy(
        out.join("declarations.toml"),
        fixture.repo.join("safix.toml"),
    )
    .unwrap();
    commit(&fixture, "declare the migrated entry");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");

    let plan_path = out.join("plan.json");
    let without_terminal = fixture.run_env(
        &["migrate", plan_path.to_str().unwrap()],
        Some(""),
        &[NO_NIX, DUMMY_STORE],
    );
    let without_terminal = without_terminal
        .expect_refusal("with no terminal to ask on, the identity cannot be opened");
    assert!(
        without_terminal
            .combined()
            .contains("is encrypted with a passphrase, and there is no terminal"),
        "{}",
        without_terminal.combined()
    );

    let staged_before = walk(&fixture.staging_dir());
    // The passphrase is typed once safix's prompt is on the terminal, as a person
    // types it, and `timeout` ends a run still waiting after the deadline, so a
    // run that asks again or never reads fails here rather than hanging.
    let picked = fixture.pick(&harness::Pick {
        arguments: &["migrate", plan_path.to_str().unwrap()],
        keystrokes: &[&["correct horse battery\n"]],
        drawn_before: &[Some("  passphrase: ")],
        prompts_on_terminal: true,
        interrupt: Some(("600", "TERM")),
        extra: &[NO_NIX, DUMMY_STORE],
        ..harness::Pick::default()
    });
    let run = picked.run;
    assert!(
        run.succeeded(),
        "the migration ran once the passphrase was given (status {:?}): {}\n{}",
        run.code,
        run.combined(),
        picked.drawn
    );
    assert_eq!(
        picked.drawn.matches("safix: unlocking").count(),
        1,
        "the passphrase is asked for once: {}",
        picked.drawn
    );
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(out.join("receipt.json")).unwrap()).unwrap();
    assert_eq!(
        receipt["sourceIdentities"]["ageKeyFile"],
        protected.canonicalize().unwrap().to_str().unwrap(),
        "the receipt names the identity the plan named, not its unlocked copy"
    );
    let file = fixture.repo.join(
        receipt["entries"][0]["destination"]["file"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        age_open(&kept, &file).as_deref(),
        Some("token-behind-a-passphrase"),
        "the value opens for the identity behind the passphrase"
    );
    assert_eq!(
        walk(&fixture.staging_dir()),
        staged_before,
        "the unlocked identity is left nowhere in staging"
    );
    assert!(
        !walk(&fixture.repo).iter().chain(&walk(&out)).any(|path| {
            std::fs::read(path)
                .is_ok_and(|bytes| bytes.windows(15).any(|w| w == b"AGE-SECRET-KEY-"))
        }),
        "no unlocked identity is written into the repository or beside the plan"
    );
}

/// Every file under `root`.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// The fixtures under `modules/flake/checks/migrate-plan/`, which
/// `checks.safix-migrate-plan-declarations` evaluates through `mkVault`.
/// `SAFIX_TEST_MIGRATE_PLAN` names them for a build whose source leaves the nix
/// modules out.
fn golden(tool: &str) -> PathBuf {
    std::env::var_os("SAFIX_TEST_MIGRATE_PLAN")
        .map_or_else(
            || {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../modules/flake/checks/migrate-plan")
            },
            PathBuf::from,
        )
        .join(tool)
}

#[test]
fn the_committed_declarations_are_what_the_generator_writes() {
    let fixture = Fixture::new();
    // Each tool's own flags: the flag, its value, and whether the value names
    // a file in the fixture.
    for (tool, extra) in [
        ("agenix", vec![("--rules", "secrets.nix", true)]),
        ("agenix-rekey", vec![("--holder", "alice", false)]),
        (
            "sops-nix",
            vec![
                ("--sops-config", ".sops.yaml", true),
                (
                    "--rename",
                    "example.json#myservice/my_subdir/my_secret=my-secret",
                    false,
                ),
            ],
        ),
    ] {
        let directory = golden(tool).canonicalize().unwrap();
        let out = fixture.scratch_dir(&format!("golden-{tool}"));
        let at = |file: &str| directory.join(file).to_str().unwrap().to_owned();
        let mut words: Vec<String> = vec![
            "migrate".into(),
            "plan".into(),
            "--from".into(),
            tool.into(),
            "--hosts".into(),
            at("hosts.nix"),
            "--subjects".into(),
            at("subjects.toml"),
            "--source-identity".into(),
            at("identity.txt"),
            "--out".into(),
            out.to_str().unwrap().into(),
        ];
        for (flag, value, is_file) in extra {
            words.push(flag.to_owned());
            words.push(if is_file { at(value) } else { value.to_owned() });
        }
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        declared(&fixture, &words).expect_success(&format!("the {tool} fixture generates a plan"));
        assert_eq!(
            std::fs::read_to_string(out.join("declarations.nix")).unwrap(),
            std::fs::read_to_string(directory.join("declarations.nix")).unwrap(),
            "{tool}: the committed declarations.nix is the generator's output; regenerate it with the command above"
        );
        let path = out.join("declarations.toml");
        let declarations = safix_core::declaration_file::load(&path, &out).unwrap();
        safix_core::declaration_file::resolve(&declarations).unwrap();
        if tool == "sops-nix" {
            std::fs::copy(&path, out.join("safix.toml")).unwrap();
            let installed =
                safix_core::declaration_file::resolve_machine(&out, "nosaxa", None).unwrap();
            let template = &installed.templates[0];
            assert_eq!(template.content, "PASSWORD=<safix:my-secret>");
            assert_eq!(template.path, "/run/demo.env");
            assert_eq!(template.owner.as_deref(), Some("admin"));
            assert_eq!(template.reload_units, ["demo.service"]);
        }
    }
}

/// The program named `name` on the test's own `PATH`.
fn on_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("{name} is on PATH"))
}

/// The suite's age plugin stand-in as `age-plugin-stub`, on a `PATH` of its own
/// ahead of the test's.
fn with_stub_plugin(fixture: &Fixture) -> (PathBuf, String) {
    let bin = fixture.scratch_dir("plugin-bin");
    let plugin = bin.join("age-plugin-stub");
    let stub = std::env::var("SAFIX_TEST_AGE_PLUGIN_STUB")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_safix-age-plugin-stub").to_owned());
    std::os::unix::fs::symlink(stub, &plugin).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    (plugin, path)
}

#[test]
fn a_plugin_source_identity_is_read_through_its_plugin() {
    let fixture = Fixture::new();
    let (plugin, path) = with_stub_plugin(&fixture);
    let legacy = fixture.scratch_dir("legacy-plugin");
    let keys = fixture.scratch_dir("plugin-keys");
    let identity = keys.join("identity.txt");
    let generated = harness::confined(&plugin)
        .arg("--generate")
        .output()
        .unwrap();
    assert!(generated.status.success());
    std::fs::write(&identity, &generated.stdout).unwrap();
    let card = String::from_utf8(generated.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("# public key: ").map(str::to_owned))
        .unwrap();
    // One raw age file is written to both, and the card's recipient is classic.
    let software = keys.join("software.txt");
    mint_classic_identity(&software);
    let software_recipient = recipient_of(&software);
    std::fs::write(
        legacy.join("secrets.nix"),
        format!("{{ \"token.age\".publicKeys = [ \"{card}\" ]; }}\n"),
    )
    .unwrap();
    std::fs::write(keys.join("value-in"), "plugin-held-token").unwrap();
    let encrypted = harness::confined("age")
        .env("PATH", &path)
        .args(["--encrypt", "--recipient", &card, "--output"])
        .arg(legacy.join("token.age"))
        .arg(keys.join("value-in"))
        .status()
        .unwrap();
    assert!(encrypted.success());
    std::fs::remove_file(keys.join("value-in")).unwrap();
    let subjects = keys.join("subjects.toml");
    std::fs::write(
        &subjects,
        format!("[users.alice]\nkeys = [\"{software_recipient}\", \"{card}\"]\n"),
    )
    .unwrap();
    let out = fixture.scratch_dir("plugin-plan");
    let with_plugin = [NO_NIX, DUMMY_STORE, ("PATH", path.as_str())];
    fixture
        .run_env(
            &[
                "migrate",
                "plan",
                "--from",
                "agenix",
                "--rules",
                legacy.join("secrets.nix").to_str().unwrap(),
                "--subjects",
                subjects.to_str().unwrap(),
                "--source-identity",
                identity.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ],
            None,
            &with_plugin,
        )
        .expect_success("a plugin key beside a software key generates a plan");
    let declarations = std::fs::read_to_string(out.join("declarations.toml")).unwrap();
    assert!(
        declarations.contains(&format!("key = \"{card}\"")),
        "{declarations}"
    );
    assert!(
        declarations.contains("[age_plugins.\"stub\"]\ninteractive = true\n"),
        "the plugin the key belongs to is declared:\n{declarations}"
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare the plugin-held secret");
    declared(&fixture, &["fix", "--yes"]).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    fixture
        .run_env(
            &["migrate", out.join("plan.json").to_str().unwrap()],
            None,
            &with_plugin,
        )
        .expect_success("the source is read, and the candidate verified, through the plugin");
    let receipt: Value =
        serde_json::from_slice(&std::fs::read(out.join("receipt.json")).unwrap()).unwrap();
    let file = fixture.repo.join(
        receipt["entries"][0]["destination"]["file"]
            .as_str()
            .unwrap(),
    );
    for opener in [&identity, &software] {
        let opened = harness::confined("age")
            .env("PATH", &path)
            .arg("--decrypt")
            .arg("--identity")
            .arg(opener)
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            opened.status.success(),
            "{}",
            String::from_utf8_lossy(&opened.stderr)
        );
        assert_eq!(
            opened.stdout,
            b"plugin-held-token",
            "{} opens the migrated value",
            opener.display()
        );
    }
}

#[test]
fn a_flakes_host_configurations_name_the_same_entries_a_hosts_file_does() {
    let fixture = Fixture::new();
    let flake = fixture.scratch_dir("legacy-flake");
    for file in std::fs::read_dir(golden("agenix")).unwrap() {
        let file = file.unwrap().path();
        if file.file_name().unwrap() != "declarations.nix" {
            std::fs::copy(&file, flake.join(file.file_name().unwrap())).unwrap();
        }
    }
    std::fs::write(
        flake.join("flake.nix"),
        "{\n  outputs = _: { nixosConfigurations = import ./hosts.nix; };\n}\n",
    )
    .unwrap();
    // A store of the test's own, at a store directory of its own, so the flake
    // is copied and evaluated with no daemon and no network: no input is
    // fetched and the registry is never read.
    let store = fixture.scratch_dir("flake-store");
    let config = format!(
        "store = local?store={0}/nix/store&state={0}/state&log={0}/log\n\
         experimental-features = nix-command flakes\nflake-registry = \n",
        store.display()
    );
    let nix = on_path("nix");
    let out = fixture.scratch_dir("flake-plan");
    let at = |file: &str| flake.join(file).to_str().unwrap().to_owned();
    let run = fixture.run_env(
        &[
            "migrate",
            "plan",
            "--from",
            "agenix",
            "--rules",
            &at("secrets.nix"),
            "--flake",
            flake.to_str().unwrap(),
            "--subjects",
            &at("subjects.toml"),
            "--source-identity",
            &at("identity.txt"),
            "--out",
            out.to_str().unwrap(),
        ],
        None,
        &[
            ("NIX_CONFIG", config.as_str()),
            ("SAFIX_NIX", nix.to_str().unwrap()),
        ],
    );
    run.expect_success("a flake's nixosConfigurations generate a plan");
    assert_eq!(
        std::fs::read_to_string(out.join("declarations.nix")).unwrap(),
        std::fs::read_to_string(golden("agenix").join("declarations.nix")).unwrap(),
        "the store copies of the flake's files are traced back to the flake"
    );
    let plan: Value =
        serde_json::from_slice(&std::fs::read(out.join("plan.json")).unwrap()).unwrap();
    for entry in plan["entries"].as_array().unwrap() {
        let source = entry["source"]["path"].as_str().unwrap();
        assert!(
            source.starts_with(flake.to_str().unwrap()),
            "{source} is the flake's file, not its store copy"
        );
    }
}

/// `plan` alone is the subcommand, and its refusal says how a plan file of that
/// name is executed, which it is.
#[test]
fn a_plan_file_named_plan_is_executed_by_its_path() {
    let fixture = Fixture::new();
    std::fs::write(fixture.repo.join("plan"), "{}").unwrap();
    let word = fixture
        .run(&["migrate", "plan"])
        .expect_refusal("the subcommand without its options");
    word.says("safix migrate ./plan");
    let file = fixture
        .run_graphical_env(&["migrate", "./plan"], &[])
        .expect_refusal("an empty plan");
    assert_eq!(
        file.refusal_code(),
        "migration_refused",
        "{}",
        file.combined()
    );
}
