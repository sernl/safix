//! A repository that declares in `safix.toml` rather than in a flake.
//!
//! Every run here resolves its declarations with the resolver built into
//! `safix`; where a test says no nix is run, `SAFIX_NIX` names a program that
//! does not exist, so an evaluation would be a refusal rather than a stub's
//! answer.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use harness::{Fixture, Run};
use std::fmt::Write as _;

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository with `safix.toml` declaring alice and bob, a required token in
/// two profiles, and an optional level with a default; the policy is written by
/// `fix` and everything is committed.
fn declared() -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ description = \"token\", held_by = \"alice\" }}\n\
         LOG_LEVEL = {{ held_by = \"alice\", default = \"lvl-canary-9\" }}\n\
         \n\
         [profiles.production]\n\
         API_TOKEN = {{ description = \"production token\" }}\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix writes the policy the declaration file implies");
    commit(&fixture, "policy");
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

#[test]
fn automatic_retirement_requires_explicit_consumer_guarantees() {
    let fixture = Fixture::new();
    let base =
        include_str!("../../../modules/flake/checks/declaration-file/fixtures/service/safix.toml");
    for (declaration, reason) in [
        (
            base.replace(", machine_stores_only = true", ""),
            "machine_stores_only",
        ),
        (
            base.replace("machine_stores_only = true", "machine_stores_only = false"),
            "--retire",
        ),
        (
            base.replace(", readers_reopen_file = true", ""),
            "readers_reopen_file",
        ),
        (
            base.replace(
                "type = \"hex\"",
                "type = \"hex\"\nrestart_units = [\"app.service\"]",
            ),
            "readers_reopen_file",
        ),
        (
            format!("{base}\n[users.alice.per_host.web.force.api_token]\n"),
            "alice",
        ),
        (
            base.replace(
                "[profiles.default.LOGIN]",
                "[profiles.default.LOGIN]\nrestart_units = [\"app.service\"]",
            ),
            "readers_reopen_file",
        ),
        (
            format!("{base}\n[users.alice.per_host.web.force.login]\n"),
            "machine_stores_only",
        ),
    ] {
        std::fs::write(fixture.repo.join("safix.toml"), declaration).unwrap();
        run(&fixture, &["list", "alice"], None)
            .expect_refusal("unsafe consumer assumption")
            .says(reason);
    }
}

fn rotating_token(mappings: &str) -> Fixture {
    let fixture = Fixture::new();
    let declaration = format!(
        r#"[project]
name = "rotation"
revision = "1.0"
[users.alice]
recipient = "{}"
[rotation.daily]
every = "1d"
[profiles.default]
TOKEN = {{ type = "hex", generate = true, held_by = "alice", rotation = "daily" }}
{mappings}"#,
        fixture.alice
    );
    std::fs::write(fixture.repo.join("safix.toml"), declaration).unwrap();
    commit(&fixture, "declare a rotation");
    run(&fixture, &["fix", "--yes"], None).expect_success("policy");
    commit(&fixture, "policy");
    fixture
}

#[test]
fn a_confirmed_named_deployment_reports_a_fresh_rotation() {
    let fixture = rotating_token("");
    run(&fixture, &["generate", "--yes", "alice", "token"], None)
        .expect_success("mint the first value");
    let initial = fixture.head();
    let document = run(
        &fixture,
        &["rotate", "--yes", "--deploy", "--json", "alice", "token"],
        None,
    )
    .json();
    assert_eq!(document["schema"], "rotate-deploy/1");
    assert_eq!(document["safixVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(document["result"]["action"], "rotate");
    assert!(document["result"]["writtenAt"].is_string());
    assert_ne!(fixture.head(), initial);
}

#[test]
fn warnings_do_not_rotate_and_an_expired_value_needs_a_person() {
    let fixture = Fixture::new();
    let declare = |expires: &str| {
        let text = format!(
            r#"[project]
name = "demo"
revision = "1.0"
[users.alice]
recipient = "{}"
[rotation.daily]
every = "1d"
warn = "1d"
[profiles.default]
TOKEN = {{ held_by = "alice", rotation = "daily", expires = "{expires}" }}
"#,
            fixture.alice
        );
        std::fs::write(fixture.repo.join("safix.toml"), text).unwrap();
        commit(&fixture, "declare deadlines");
    };
    declare("9999-12-31");
    run(&fixture, &["fix", "--yes"], None).expect_success("policy");
    commit(&fixture, "policy");
    run(&fixture, &["set", "alice", "token"], Some("canary-expiry"))
        .expect_success("seed the countdown");
    run(&fixture, &["check"], None)
        .expect_success("warnings alone do not fail check")
        .says("expires on 9999-12-31 UTC")
        .says("is due for rotation in");
    run(&fixture, &["list", "alice"], None)
        .says("(soon)")
        .says("expires 9999-12-31");
    let preview = || run(&fixture, &["rotate", "--due", "--dry-run", "--json"], None).json();
    let plan = preview();
    assert_eq!(plan["due"], serde_json::json!([]));
    assert_eq!(plan["upcoming"][0]["name"], "token");
    assert_eq!(plan["upcoming"][1]["expires"], "9999-12-31");
    declare("2000-02-29");
    run(&fixture, &["set", "alice", "token"], Some("renewed-canary"))
        .expect_success("renewal does not edit issuer policy")
        .says("still expired until you update expires");
    run(&fixture, &["check"], None)
        .expect_refusal("expiry needs a replacement")
        .says("expired on 2000-02-29 UTC")
        .says("does not move the expiry date");
    assert_eq!(preview()["typed"][0]["remedy"], "safix set alice token");
    let notice = fixture.repo.join(".git/notice");
    let command = serde_json::json!([
        "/bin/sh",
        "-c",
        r#"IFS= read -r report; printf '%s' "$report" > "$1"; exit 1"#,
        "notify",
        notice
    ]);
    run(
        &fixture,
        &["rotate", "--due", "--notify", &command.to_string()],
        None,
    )
    .expect_success("failed notification does not change the result")
    .says("rotation notification failed");
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(notice).unwrap()).unwrap();
    assert_eq!(
        report["entries"],
        serde_json::json!([{
            "name": "token", "user": "alice", "state": "manual", "next": "safix set alice token"
        }])
    );
    assert!(!report.to_string().contains("canary-expiry"));
}

#[test]
fn check_distinguishes_the_boot_grant_from_the_machine_grant() {
    let fixture = Fixture::new();
    let boot = fixture.new_classic_recipient();
    let declarations = format!(
        r#"[project]
name = "demo"
revision = "1.0"
[users.alice]
recipient = "{}"
[users.early]
recipient = "{boot}"
[machines.web]
recipient = "{}"
identity.key_file = "/root/web.txt"
installer.initrd_identity = "early"
[profiles.default]
UNLOCK = {{ held_by = "alice", shared_with = ["web"], needed_for = "initrd", format = "age" }}
OTHER = {{ held_by = "alice", shared_with = ["web", "early"], needed_for = "initrd", format = "age" }}
SESSION = {{ held_by = "alice", shared_with = ["web"], format = "age" }}
"#,
        fixture.alice, fixture.bob
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare one missing early grant");
    run(&fixture, &["fix", "--yes"], None).expect_success("write policy");
    commit(&fixture, "policy");
    let report = run(&fixture, &["check", "--json"], None);
    assert_eq!(report.code, Some(1), "{}", report.combined());
    let document = report.json();
    let mut missing = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["code"] == "safix::check::initrd_identity_missing");
    let finding = missing
        .next()
        .expect("the early identity cannot open unlock");
    assert_eq!(finding["machine"], "web");
    assert_eq!(finding["identity"], "early");
    assert_eq!(finding["name"], "unlock");
    assert_eq!(finding["fails"], true);
    assert!(missing.next().is_none());
}

/// The first word of every line `list` prints: the names it reports.
fn listed(run: &Run) -> Vec<String> {
    run.output()
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn profile_selects_the_placement_for_set_and_get() {
    let fixture = declared();
    run(
        &fixture,
        &["set", "alice", "api_token"],
        Some("development"),
    )
    .expect_success("set in the default profile");
    run(
        &fixture,
        &["--profile", "production", "set", "alice", "api_token"],
        Some("production"),
    )
    .expect_success("set in the production profile");

    let default = run(&fixture, &["get", "alice", "api_token"], None).expect_success("get");
    assert_eq!(default.stdout, b"development");
    let production = fixture
        .run_env(
            &["get", "alice", "api_token"],
            None,
            &[NO_NIX, ("SAFIX_PROFILE", "production")],
        )
        .expect_success("get through SAFIX_PROFILE");
    assert_eq!(production.stdout, b"production");

    // The placement is the entry name with the profile appended, so the bare
    // placement name of another profile is not a way around the selection.
    let both = listed(&run(&fixture, &["list", "alice"], None).expect_success("list"));
    assert!(both.iter().any(|name| name == "api_token"), "{both:?}");
    assert!(
        both.iter().any(|name| name == "api_token--production"),
        "{both:?}"
    );
    let narrowed = listed(
        &run(
            &fixture,
            &["--profile", "production", "list", "alice"],
            None,
        )
        .expect_success("list in one profile"),
    );
    assert!(
        narrowed.iter().any(|name| name == "api_token--production"),
        "{narrowed:?}"
    );
    assert!(
        !narrowed.iter().any(|name| name == "api_token"),
        "{narrowed:?}"
    );
}

#[test]
fn an_undeclared_profile_is_refused() {
    let fixture = declared();
    let refused = fixture
        .run_graphical(&["--profile", "staging", "list", "alice"])
        .expect_refusal("an undeclared profile");
    assert!(
        refused.refusal_code().starts_with("unknown_profile"),
        "{}",
        refused.stderr
    );
    refused.says("production");
}

#[test]
fn every_command_accepts_a_project_without_nix() {
    let fixture = declared();
    let bin = fixture.work.join("without-nix");
    std::fs::create_dir(&bin).unwrap();
    for tool in ["git", "age", "age-keygen", "sops"] {
        let source = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|dir| dir.join(tool))
            .find(|file| file.is_file())
            .unwrap_or_else(|| panic!("missing {tool}"));
        std::os::unix::fs::symlink(source, bin.join(tool)).unwrap();
    }
    let card = fixture.card_env();
    let mut env: Vec<_> = card
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    env.extend([NO_NIX, ("PATH", bin.to_str().unwrap())]);
    let commands: &[&[&str]] = &[
        &["init"],
        &["set", "alice", "absent"],
        &["import", "alice", "missing.env"],
        &["edit", "alice", "absent"],
        &["get", "alice", "absent"],
        &["view", "alice", "absent"],
        &["run", "--only", "absent", "--", "true"],
        &["env", "--only", "absent", "--format", "shell"],
        &["credential", "aws", "--only", "absent"],
        &["list", "alice"],
        &["log"],
        &["generate", "alice", "absent"],
        &["check"],
        &["sign", "--roster"],
        &["trust", "--show"],
        &["fix", "--yes"],
        &["prune"],
        &["audit", "keepassxc"],
        &["sync", "keepassxc"],
        &["keygen", "--show"],
        &["migrate", "missing.json"],
        &["identity", "restore", "missing.age"],
        &["adduser", "carol", &fixture.bob],
        &["enroll", "alice"],
        &["group", "add", "ops", "alice"],
        &["rotate", "alice", "absent"],
        &["rotation", "set", "alice", "api_token", "weekly"],
        &[
            "upload",
            "missing",
            "--directory",
            ".",
            "--identity",
            "missing",
        ],
        &["completions", "bash"],
        &["schema"],
        &["provider"],
        &["install", "missing.json", "--dry-run"],
        &["bundle", "missing", "--output", "bundle"],
        &["deploy", "missing", "--to", "unreachable.invalid"],
        &["host", "status", "--user"],
        &["merge"],
    ];
    let help = fixture.run_graphical_env(&["--help"], &env).combined();
    let verbs: std::collections::BTreeSet<_> = help
        .lines()
        .filter_map(|line| line.strip_prefix("  safix ")?.split_whitespace().next())
        .collect();
    assert!(verbs.contains("adduser"));
    for verb in verbs {
        let args = commands
            .iter()
            .find(|args| args[0] == verb)
            .unwrap_or_else(|| panic!("no invocation for {verb}"));
        let run = fixture.run_graphical_env(args, &env);
        let status = run
            .code
            .unwrap_or_else(|| panic!("{verb} did not exit normally"));
        let diagnostic = run
            .stderr
            .lines()
            .find_map(|line| line.trim().strip_prefix("safix::"))
            .and_then(|line| line.split_whitespace().next())
            .unwrap_or("no diagnostic");
        eprintln!("without nix: {verb} exited {status}, {diagnostic}");
        assert!(!run.stderr.contains("safix::needs_nix"), "{verb} needs nix");
        assert_ne!(diagnostic, "usage", "invalid invocation for {verb}");
    }
}

#[test]
fn adduser_and_rotation_preserve_the_declaration_and_refresh_the_policy() {
    let fixture = declared();
    let key = fixture.work.join("carol.age");
    harness::mint_identity(&key);
    let recipient = harness::recipient_of(&key);
    let path = fixture.repo.join("safix.toml");
    let base = std::fs::read_to_string(&path)
        .unwrap()
        .replace(
            "API_TOKEN = { description = \"token\",",
            "'API_TOKEN' = { description = 'token',",
        )
        .replace('\n', "\r\n");
    let base = format!("{base}\r\n[rotation.weekly]\r\nevery = '7d' # keep\r\n");
    std::fs::write(&path, &base).unwrap();
    commit(&fixture, "declare a policy");
    run(&fixture, &["adduser", "carol", &recipient, "--yes"], None).expect_success("adduser");
    let added = std::fs::read_to_string(&path).unwrap();
    assert!(added.starts_with(&base));
    assert!(added.contains(&format!("[users.carol]\r\nrecipient = \"{recipient}\"\r\n")));
    assert!(
        fixture
            .git(&["show", "HEAD:.sops.yaml"])
            .contains(&recipient)
    );
    assert_eq!(fixture.paths_in("HEAD"), [".sops.yaml", "safix.toml"]);

    run(
        &fixture,
        &["rotation", "set", "alice", "api_token", "weekly"],
        None,
    )
    .expect_success("rotation set");
    let set = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        set,
        added.replacen(
            "held_by = \"alice\"",
            "held_by = \"alice\", rotation = \"weekly\"",
            1
        )
    );
    run(&fixture, &["rotation", "unset", "alice", "api_token"], None)
        .expect_success("rotation unset");
    assert_eq!(std::fs::read_to_string(path).unwrap(), added);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn toml_missing_hook_shell_refuses_before_adding_a_person() {
    let fixture = declared();
    let bin = fixture.work.join("git-only");
    std::fs::create_dir(&bin).unwrap();
    let git = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|file| file.is_file())
        .unwrap();
    std::os::unix::fs::symlink(git, bin.join("git")).unwrap();
    let path = fixture.repo.join("safix.toml");
    let text = format!(
        "onboarding_hook = 'true'\n{}",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &text).unwrap();
    commit(&fixture, "configure a hook");
    let head = fixture.head();
    fixture
        .run_env(
            &["adduser", "carol", &fixture.alice, "--yes"],
            None,
            &[NO_NIX, ("PATH", bin.to_str().unwrap())],
        )
        .expect_refusal("missing hook shell")
        .says("bash");
    assert_eq!(fixture.head(), head);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn toml_refuses_a_cycle_without_changing_a_byte() {
    let fixture = declared();
    let path = fixture.repo.join("safix.toml");
    let original = format!(
        "{}\r\n[groups]\r\nops = {{ members = ['alice'] }} # review\r\nrota.members = ['ops']\r\n",
        std::fs::read_to_string(&path)
            .unwrap()
            .replace('\n', "\r\n")
    );
    std::fs::write(&path, &original).unwrap();
    commit(&fixture, "declare nested groups");
    let head = fixture.head();
    run(&fixture, &["group", "add", "ops", "rota"], None)
        .expect_refusal("cyclic membership")
        .says("membership cycle");
    assert_eq!(std::fs::read(&path).unwrap(), original.as_bytes());
    assert_eq!(fixture.head(), head);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn group_and_rotation_edit_the_extended_file_not_the_root() {
    let fixture = declared();
    let root = fixture.repo.join("safix.toml");
    let key = fixture.work.join("carol.age");
    harness::mint_identity(&key);
    let child = format!(
        "{}\n[users.carol]\nrecipient = '{}'\n",
        std::fs::read_to_string(&root)
            .unwrap()
            .replace("[project]", "[project]\nextends = ['common.toml']"),
        harness::recipient_of(&key)
    );
    let base = "[project]\r\nname = 'base'\r\nrevision = '1.0'\r\n\
        [groups.'oncall'] # operators\r\nmembers = [\r\n  'alice', # keep, here\r\n]\r\n\
        [rotation.weekly]\r\nevery = '7d'\r\n[rotation.daily]\r\nevery = '1d'\r\n\
        [profiles.default.ON_CALL]\r\nheld_by = 'carol'\r\nshared_with = ['oncall']\r\n\
        rotation = 'daily' # review cadence\r\n";
    let path = fixture.repo.join("common.toml");
    std::fs::write(&root, &child).unwrap();
    std::fs::write(&path, base).unwrap();
    commit(&fixture, "declare the group and grant in a base file");
    run(&fixture, &["fix", "--yes"], None).expect_success("write the old policy");
    commit(&fixture, "policy without bob");
    let policy = fixture.git(&["show", "HEAD:.sops.yaml"]);
    run(&fixture, &["group", "add", "oncall", "bob"], None).expect_success("add bob");
    assert_eq!(fixture.paths_in("HEAD"), [".sops.yaml", "common.toml"]);
    assert_ne!(fixture.git(&["show", "HEAD:.sops.yaml"]), policy);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        base.replace("'alice', #", "'alice', 'bob', #")
    );
    run(&fixture, &["group", "remove", "oncall", "bob"], None).expect_success("remove bob");
    assert_eq!(fixture.git(&["show", "HEAD:.sops.yaml"]), policy);
    let removed = std::fs::read_to_string(&path).unwrap();
    assert_eq!(removed, base);
    run(
        &fixture,
        &["rotation", "set", "carol", "on_call", "weekly"],
        None,
    )
    .expect_success("replace policy");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        removed.replace("'daily'", "'weekly'")
    );
    assert_eq!(std::fs::read_to_string(root).unwrap(), child);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn toml_unsetting_the_only_dotted_field_preserves_the_entry() {
    let fixture = Fixture::new();
    let file = fixture.repo.join("safix.toml");
    let base = format!(
        "[project]\nname='demo'\nrevision='1.0'\n[users.alice]\nrecipient='{}'\n\
         [rotation.daily]\nevery='1d'\n[profiles.default]\n\
         TOKEN.rotation='daily' # keep\nEXTRA={{}}\n",
        fixture.alice
    );
    std::fs::write(&file, &base).unwrap();
    commit(&fixture, "declare a dotted entry");
    run(&fixture, &["rotation", "unset", "alice", "token"], None)
        .expect_success("remove the entry's only field");
    let expected = base.replace("TOKEN.rotation='daily'", "TOKEN = {}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), expected);
}

#[test]
fn toml_removal_drops_all_equivalent_spellings_and_changes_the_policy() {
    let fixture = Fixture::new();
    let file = fixture.repo.join("safix.toml");
    let key = fixture.work.join("carol.age");
    harness::mint_identity(&key);
    let base = format!(
        "[project]\nname='demo'\nrevision='1.0'\n[users.alice]\nrecipient='{}'\n\
         [users.bob]\nrecipient='{}'\n[users.carol]\nrecipient='{}'\n\
         [groups.ops]\nmembers=['carol', 'bob', \"b\\u006fb\", \"\"\"bob\"\"\"] # note\n\
         [profiles.default]\nTOKEN={{held_by='alice',shared_with=['ops']}}\n",
        fixture.alice,
        fixture.bob,
        harness::recipient_of(&key)
    );
    std::fs::write(&file, &base).unwrap();
    commit(&fixture, "declare equivalent names");
    run(&fixture, &["fix", "--yes"], None).expect_success("original policy");
    commit(&fixture, "policy before removal");
    let policy = fixture.git(&["show", "HEAD:.sops.yaml"]);
    run(&fixture, &["group", "remove", "ops", "bob"], None).expect_success("remove bob");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        base.replace(", 'bob', \"b\\u006fb\", \"\"\"bob\"\"\"", "")
    );
    assert_ne!(fixture.git(&["show", "HEAD:.sops.yaml"]), policy);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn toml_pending_machines_warn_on_write_and_name_the_waiting_file() {
    let fixture = Fixture::new();
    let text = format!(
        "[project]\nname='demo'\nrevision='1.0'\n[users.alice]\nrecipient='{}'\n\
         [machines.spare]\npending=true\n[profiles.default]\n\
         TOKEN={{held_by='alice',shared_with=['spare']}}\n",
        fixture.alice
    );
    std::fs::write(fixture.repo.join("safix.toml"), text).unwrap();
    commit(&fixture, "grant the pending machine access");
    run(&fixture, &["fix", "--yes"], None).expect_success("write policy");
    commit(&fixture, "policy");
    run(&fixture, &["set", "alice", "token"], Some("value"))
        .expect_success("set")
        .says("spare is pending, so it cannot read this yet");
    let report = run(&fixture, &["check"], None).expect_refusal("pending machine");
    report.says("recipient in [machines.spare] in safix.toml");
    report.says("secrets/safix/shared/alice,spare/secrets.yaml");
    report.silent_about("flake.safix");
}

/// A real Nix store and daemon live outside the Rust suite's build sandbox.
/// Set `SAFIX_TEST_FLAKE` to the checkout's store path on a host with Nix.
#[test]
fn a_mixed_flake_edits_toml_and_refuses_a_second_definition() {
    let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") else {
        return;
    };
    let fixture = Fixture::new();
    let flake = |extra: &str| {
        format!(
            r#"{{
      inputs.safix.url = "path:{source}";
      outputs = {{ self, safix }}: {{
        safix.lib = safix.lib.mkVault {{
          root = self;
          modules = [
            {{ flake.safix.declarationFile = ./people.toml; }}
            {{ {extra} }}
          ];
        }};
      }};
    }}"#
        )
    };
    let people = format!(
        "[project]\nname = 'demo'\nrevision = '1.0'\n\
         [users.alice]\nrecipient = '{}'\n[users.bob]\nrecipient = '{}'\n\
         [groups.oncall]\nmembers = ['alice'] # rota\n\
         [rotation.weekly]\nevery = '7d'\n[profiles.default]\nTOKEN = {{ held_by = 'alice' }}\n",
        fixture.alice, fixture.bob
    );
    let path = fixture.repo.join("flake.nix");
    std::fs::write(&path, flake("")).unwrap();
    std::fs::write(fixture.repo.join("people.toml"), &people).unwrap();
    commit(&fixture, "declare in a flake");
    assert!(
        harness::confined("nix")
            .current_dir(&fixture.repo)
            .args(["flake", "lock"])
            .status()
            .unwrap()
            .success()
    );
    commit(&fixture, "lock the flake");
    let invoke = |args: &[&str]| fixture.run_env(args, None, &[("SAFIX_NIX", "nix")]);
    invoke(&["group", "add", "oncall", "bob"]).expect_success("edit the flake's group");
    assert!(
        fixture
            .git(&["show", "HEAD:people.toml"])
            .contains("['alice', 'bob'] # rota")
    );
    invoke(&["rotation", "set", "alice", "token", "weekly"])
        .expect_success("edit the flake's entry");
    assert!(
        fixture
            .git(&["show", "HEAD:people.toml"])
            .contains("rotation = \"weekly\"")
    );
    std::fs::write(path, flake("flake.safix.groups.oncall.members = [ ];")).unwrap();
    commit(&fixture, "also define the group in nix");
    let head = fixture.head();
    invoke(&["group", "remove", "oncall", "bob"])
        .expect_refusal("ambiguous group")
        .says("is also defined in");
    assert_eq!(fixture.head(), head);
    assert_eq!(fixture.git(&["status", "--porcelain"]), "");
}

#[test]
fn no_nix_is_invoked_under_a_declaration_file() {
    let fixture = declared();
    run(&fixture, &["set", "alice", "api_token"], Some("value")).expect_success("set");
    run(&fixture, &["get", "alice", "api_token"], None).expect_success("get");
    run(&fixture, &["list", "alice"], None).expect_success("list");
    run(&fixture, &["check"], None);
    run(&fixture, &["fix", "--yes"], None).expect_success("fix");
}

#[test]
fn check_judges_requiredness_per_profile() {
    let fixture = declared();
    let missing = run(&fixture, &["check"], None).expect_refusal("check with nothing set");
    missing.says("api_token");

    run(&fixture, &["set", "alice", "api_token"], Some("one")).expect_success("set");
    let production_missing =
        run(&fixture, &["check"], None).expect_refusal("check with the production token unset");
    production_missing.says("api_token--production");

    // With the production profile selected, the default profile's names are
    // not reported, and its own unset token still fails the run.
    let narrowed = run(&fixture, &["--profile", "production", "check"], None)
        .expect_refusal("check in production");
    narrowed.says("api_token--production");
    narrowed.silent_about("'api_token' ");

    run(
        &fixture,
        &["--profile", "production", "set", "alice", "api_token"],
        Some("two"),
    )
    .expect_success("set in production");
    let optional =
        run(&fixture, &["check"], None).expect_success("the optional level does not fail the run");
    optional.says("log_level");
    optional.says("is optional");
    optional.silent_about("lvl-canary-9");
}

#[test]
fn presence_groups_are_judged_by_their_mode() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         GITHUB_TOKEN = {{ required = {{ exactly_one = \"forge\" }} }}\n\
         GITLAB_TOKEN = {{ required = {{ exactly_one = \"forge\" }} }}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix");
    commit(&fixture, "policy");

    let none = run(&fixture, &["check"], None).expect_refusal("no member present");
    none.says("forge");

    run(&fixture, &["set", "alice", "github_token"], Some("one")).expect_success("set");
    let one = run(&fixture, &["check"], None).expect_success("exactly one member present");
    one.silent_about("forge");

    run(&fixture, &["set", "alice", "gitlab_token"], Some("two")).expect_success("set");
    let both = run(&fixture, &["check"], None).expect_refusal("two members present");
    both.says("forge");
}

/// Every message that names where a declaration is written names the
/// declaration file, never `flake.safix`.
#[test]
fn messages_name_the_declaration_file_not_the_flake() {
    let fixture = declared();
    let cases: [(&[&str], &str); 3] = [
        (
            &["get", "carol", "api_token"],
            "the [users] tables of safix.toml",
        ),
        (&["get", "alice", "nope"], "[users.alice] in safix.toml"),
        (
            &["check"],
            "[users.alice] in safix.toml declares 'api_token'",
        ),
    ];
    for (arguments, says) in cases {
        let refused = run(&fixture, arguments, None).expect_refusal(&arguments.join(" "));
        refused.says(says);
        refused.silent_about("flake.safix");
    }

    let empty = run(&fixture, &["list", "bob"], None).expect_success("list of nobody's");
    empty.says("[users.bob] in safix.toml holds no secret.");
}

#[test]
fn no_default_user_names_the_declaration_file() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [users.bob]\n\
         recipient = \"{bob}\"\n\
         \n\
         [profiles.default]\n\
         TOKEN = {{ carried_by = [\"alice\", \"bob\"] }}\n",
        alice = fixture.alice,
        bob = fixture.bob,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    let nobody = fixture
        .run_env(&["get", "token"], None, &[NO_NIX, ("USER", "zed")])
        .expect_refusal("no default user");
    nobody.says("not declared in the [users] tables of safix.toml");
    nobody.silent_about("flake.safix");
}

/// The heading 0.4.0 wrote above the two anchoring rules, against the one
/// written now, as committed comment lines.
const PREVIOUS_HEADING: (&str, &str) = (
    "# ── path rules stay anchored at both ends ──\n\
     # Every rule is anchored at both ends, and each end guards against a different\n\
     # failure:\n",
    "# ── anchoring is load-bearing ──\n\
     # Anchoring survives every edit to the generator, in two independent ways:\n",
);

/// The passages 0.4.0 wrote in the header of a policy with anything but keyed
/// YAML, against the ones written now: two lines it let run past the width,
/// and the directory-wildcard sentence it was meant to replace and did not.
const PREVIOUS_EXTENDED: [(&str, &str); 3] = [
    (
        "# everyone the owner shares it with, each document belongs to exactly one\n\
         # audience, and each file gets one rule naming exactly that audience's\n\
         # recipients.\n",
        "# everyone the owner shares it with, each document belongs to exactly one audience, and\n\
         # each file gets one rule naming exactly that audience's recipients.\n",
    ),
    (
        "#   1. Every `path_regex` ends on its supported format's literal\n\
         #      extension. A rule that did not\n",
        "#   1. Every `path_regex` ends on its supported format's literal extension. A rule that did not\n",
    ),
    (
        "#      instead of silently inheriting a person's recipients. Only ordinary\n\
         #      keyed YAML uses the directory wildcard; other documents use exact file\n\
         #      rules. Raw .age rules declare recipients for the safix driver, not SOPS\n\
         #      operations. Raw age has no verifiable recipient roster.\n",
        "#      instead of silently inheriting a person's recipients. It is `[^/]*`\n\
         #      rather than one literal filename so that a file placed beside a person's\n\
         #      secrets rides the same custody instead of being stranded with no rule at\n\
         #      all.\n",
    ),
];

/// The lines of a policy that are not comments: what sops reads.
fn uncommented(policy: &str) -> Vec<&str> {
    policy
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

/// Commit the policy as 0.4.0 wrote it, then hold what an upgraded operator
/// sees: every verb but `check` works under it, `check` names it as drift
/// with `safix fix` as the remedy, and one `fix` writes the current policy by
/// changing comment lines alone, so no rule and no ciphertext moves.
fn previous_header_converges(fixture: &Fixture, passages: &[(&str, &str)]) {
    let path = fixture.repo.join(".sops.yaml");
    let current = std::fs::read_to_string(&path).unwrap();
    let mut previous = current.clone();
    for (now, then) in passages {
        assert_eq!(previous.matches(now).count(), 1, "{now}");
        previous = previous.replacen(now, then, 1);
    }
    assert_eq!(uncommented(&previous), uncommented(&current));
    std::fs::write(&path, &previous).unwrap();
    commit(fixture, "the policy 0.4.0 wrote");

    run(fixture, &["set", "alice", "api_token"], Some("value"))
        .expect_success("set under the previous header");
    commit(fixture, "value");
    let before = fixture.head();

    let read = run(fixture, &["get", "alice", "api_token"], None)
        .expect_success("get under the previous header");
    assert_eq!(read.stdout, b"value");
    run(fixture, &["list", "alice"], None).expect_success("list under the previous header");
    let drift = run(fixture, &["check"], None).expect_refusal("check under the previous header");
    drift.says(".sops.yaml differs from the policy");
    drift.says("safix fix");

    run(fixture, &["fix", "--yes"], None).expect_success("fix");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), current);
    assert_eq!(fixture.git(&["diff", "--name-only", &before]), ".sops.yaml");
    assert_eq!(
        fixture.git(&["ls-files", "--others", "--exclude-standard"]),
        ""
    );
    run(fixture, &["check"], None).silent_about(".sops.yaml differs");
}

#[test]
fn a_keyed_policy_with_the_previous_header_converges_in_one_fix() {
    let fixture = declared();
    previous_header_converges(&fixture, &[PREVIOUS_HEADING]);
}

#[test]
fn an_extended_policy_with_the_previous_header_converges_in_one_fix() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ held_by = \"alice\" }}\n\
         SETTINGS = {{ held_by = \"alice\", format = \"json\" }}\n",
        alice = fixture.alice,
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    let mut passages = vec![PREVIOUS_HEADING];
    passages.extend(PREVIOUS_EXTENDED);
    previous_header_converges(&fixture, &passages);
}

/// The revocation passage 0.6.0 wrote, which named a direct `sops` edit as a
/// revocation, against the one written now.
const PREVIOUS_REVOCATION: (&str, &str) = (
    "# declared here, which aligns ciphertext with policy and is not revocation; a\n\
     # file it takes someone out of also gets a new data key. Revoking is a new\n\
     # value, written with `safix set <user> <name>` or `safix rotate <user> <name>`,\n\
     # which gives the file a new data key as it writes. Edit a file with sops\n\
     # directly only after `sops rotate --in-place <file>`: sops keeps the data key\n\
     # it finds, and a file narrowed by safix 0.6.0 or earlier still has the one\n\
     # its removed recipients held.\n",
    "# declared here, which aligns ciphertext with policy and is not revocation;\n\
     # revoking is a new value, which is `safix generate --regenerate <user> <name>`\n\
     # or `sops <file>`.\n",
);

/// A policy 0.6.0 wrote is reported as `safix::check::policy_differs` with
/// exit status 1, and one `fix` rewrites its header alone.
#[test]
fn a_policy_with_the_0_6_0_header_converges_in_one_fix() {
    let fixture = declared();
    let path = fixture.repo.join(".sops.yaml");
    let current = std::fs::read_to_string(&path).unwrap();
    let (now, then) = PREVIOUS_REVOCATION;
    assert_eq!(current.matches(now).count(), 1, "{current}");
    std::fs::write(&path, current.replacen(now, then, 1)).unwrap();
    commit(&fixture, "the policy 0.6.0 wrote");

    let report = run(&fixture, &["check", "--json"], None);
    assert_eq!(report.code, Some(1), "{}", report.combined());
    assert!(
        report.output().contains("safix::check::policy_differs"),
        "{}",
        report.output()
    );

    std::fs::write(&path, &current).unwrap();
    commit(&fixture, "the policy written now");
    previous_header_converges(&fixture, &[PREVIOUS_REVOCATION]);
}

/// A write whose identity opens nothing names the sops subcommand, its exit
/// status and the identity file it was given, or where safix looked when it
/// found none, and never the value it was asked to write.
#[test]
fn an_identity_that_opens_nothing_is_named_in_the_refusal() {
    let fixture = declared();
    run(&fixture, &["set", "alice", "api_token"], Some("one")).expect_success("set");
    commit(&fixture, "value");
    let config = fixture.work.join("config");
    let config = config.to_str().unwrap();
    let other = fixture.work.join("other-key.txt");
    harness::mint_identity(&other);
    let other = other.to_str().unwrap();

    let wrong = fixture
        .run_env(
            &["set", "alice", "api_token"],
            Some("two-canary-7"),
            &[
                NO_NIX,
                ("SOPS_AGE_KEY_FILE", other),
                ("XDG_CONFIG_HOME", config),
            ],
        )
        .expect_refusal("set with an identity that opens nothing");
    wrong.says("sops set exited with status 128");
    wrong.says(&format!("no identity safix offered opens the document's data key; it offered the age identities in {other}"));
    wrong.says(&format!("file: {other}, which SOPS_AGE_KEY_FILE names"));
    wrong.silent_about("two-canary-7");

    let none = fixture
        .run_env(
            &["set", "alice", "api_token"],
            Some("two-canary-7"),
            &[
                NO_NIX,
                ("SOPS_AGE_KEY_FILE", ""),
                ("XDG_CONFIG_HOME", config),
            ],
        )
        .expect_refusal("set with no identity file");
    none.says("sops set exited with status 128");
    none.says("no identity was found to open the document's data key");
    none.says(&format!(
        "file: none; SOPS_AGE_KEY_FILE and SAFIX_AGE_KEY_FILE are unset, and there is no {config}/sops/age/keys.txt"
    ));
    none.silent_about("two-canary-7");
}

// ── store mappings and mirrors ──────────────────────────────────────────────

/// A mapping and a mirror written in `safix.toml` reach `safix sync` through
/// the built-in resolver: the hand-written mapping and the one entry the
/// mirror's glob selects are pushed, and the entry the glob leaves out is not.
#[test]
fn a_mapping_and_a_mirror_in_the_file_are_converged_without_nix() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ held_by = \"alice\" }}\n\
         DEPLOY_KEY = {{ held_by = \"alice\" }}\n\
         MAIL_PASSWORD = {{ held_by = \"alice\" }}\n\
         \n\
         [pass]\n\
         store = \"{store}\"\n\
         \n\
         [pass.mappings.api]\n\
         mode = \"safix-to-pass\"\n\
         safix = {{ user = \"alice\", name = \"api_token\" }}\n\
         pass = {{ path = \"alice/api\" }}\n\
         \n\
         [mirrors.everyone]\n\
         users = [\"alice\"]\n\
         names = [\"deploy*\"]\n\
         pass = {{ mode = \"safix-to-pass\", pass = {{ path = \"mirrored/{{user}}/{{name}}\", fields = {{ username = \"{{user}}\" }} }} }}\n",
        alice = fixture.alice,
        store = fixture.pass_store().display(),
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    for (name, value) in [
        ("api_token", "toml-api-canary"),
        ("deploy_key", "toml-deploy-canary"),
        ("mail_password", "toml-mail-canary"),
    ] {
        run(&fixture, &["set", "alice", name], Some(value)).expect_success("seeding");
    }
    fixture.pass_store_exists();

    let mut extra = fixture.pass_env();
    extra.push((NO_NIX.0.to_owned(), NO_NIX.1.to_owned()));
    let extra: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let synced = fixture
        .run_sync(&["sync", "pass"], "", &extra)
        .expect_success("a sync of the file's own mappings");
    synced.says("api  alice.api_token -> alice/api  safix-to-pass  updated");
    synced.says(
        "everyone.alice.deploy_key  alice.deploy_key -> mirrored/alice/deploy_key  safix-to-pass  updated",
    );
    synced.silent_about("mail_password");

    assert_eq!(
        fixture.pass_holds("alice/api").as_deref(),
        Some("toml-api-canary")
    );
    assert_eq!(
        fixture.pass_holds("mirrored/alice/deploy_key").as_deref(),
        Some("toml-deploy-canary\n\nlogin: alice\n"),
        "the mirror's substituted field did not reach the record"
    );
    assert_eq!(fixture.pass_holds("mirrored/alice/mail_password"), None);
}

/// One entry mapped to a registered target and to pass, and a mirror with a leg
/// on each, written in `safix.toml`: one `safix sync` converges all of them,
/// and no `nix` program runs.
#[test]
fn one_run_converges_an_entry_with_the_keyring_and_pass_without_nix() {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         API_TOKEN = {{ held_by = \"alice\" }}\n\
         DEPLOY_KEY = {{ held_by = \"alice\" }}\n\
         \n\
         [pass]\n\
         store = \"{store}\"\n\
         \n\
         [pass.mappings.api]\n\
         mode = \"two-way\"\n\
         safix = {{ user = \"alice\", name = \"api_token\" }}\n\
         pass = {{ path = \"alice/api\" }}\n\
         \n\
         [secret-service.mappings.api-keyring]\n\
         mode = \"two-way\"\n\
         safix = {{ user = \"alice\", name = \"api_token\" }}\n\
         secret-service = {{ attributes = {{ service = \"api\", account = \"alice\" }} }}\n\
         \n\
         [mirrors.deploys]\n\
         users = [\"alice\"]\n\
         names = [\"deploy*\"]\n\
         pass = {{ mode = \"safix-to-pass\", pass = {{ path = \"mirrored/{{name}}\" }} }}\n\
         secret-service = {{ mode = \"safix-to-secret-service\", secret-service = {{ attributes = {{ service = \"{{name}}\", account = \"{{user}}\" }} }} }}\n",
        alice = fixture.alice,
        store = fixture.pass_store().display(),
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    for (name, value) in [
        ("api_token", "toml-api-canary"),
        ("deploy_key", "toml-deploy-canary"),
    ] {
        run(&fixture, &["set", "alice", name], Some(value)).expect_success("seeding");
    }
    fixture.pass_store_exists();

    let mut extra = fixture.pass_env();
    extra.extend(fixture.secret_service_env());
    // The bare form could reach a database, so the harness wants the stub named.
    extra.extend(fixture.store_env());
    extra.push((NO_NIX.0.to_owned(), NO_NIX.1.to_owned()));
    let extra: Vec<(&str, &str)> = extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let synced = fixture
        .run_sync(&["sync"], "", &extra)
        .expect_success("one run over both stores");
    synced.says("api  alice.api_token -> alice/api  two-way  updated");
    synced.says("api-keyring  alice.api_token -> account=alice service=api  two-way  updated");
    synced.says(
        "deploys.alice.deploy_key  alice.deploy_key -> account=alice service=deploy_key  safix-to-secret-service  updated",
    );

    assert_eq!(
        fixture.pass_holds("alice/api").as_deref(),
        Some("toml-api-canary")
    );
    assert_eq!(
        fixture.pass_holds("mirrored/deploy_key").as_deref(),
        Some("toml-deploy-canary")
    );
    let keyring =
        std::fs::read_to_string(fixture.secret_service_spool().join("keyring.json")).unwrap();
    // The stand-in keeps each value as hexadecimal.
    for value in ["toml-api-canary", "toml-deploy-canary"] {
        let held = value.bytes().fold(String::new(), |mut held, byte| {
            write!(held, "{byte:02x}").unwrap();
            held
        });
        assert!(keyring.contains(&held), "{value} did not reach the keyring");
    }

    let again = fixture
        .run_sync(&["sync"], "", &extra)
        .expect_success("a second run");
    again.says("api-keyring  alice.api_token <-> account=alice service=api  two-way  unchanged");
}

// ── the editor schema and the parser ───────────────────────────────────────
//
// `schema/declaration-file.schema.json` is written by hand, so these tests hold
// it to the parser. Each table level lists the fields the parser reads, one
// document per field, and the fields it refuses by name; the schema's property
// names at that level must be the same two sets. With `SAFIX_JSON_CORPUS` set,
// every document goes to the corpus `checks.safix-json-schemas` validates:
// those the parser accepts under `declaration-file/`, which must validate, and
// those it refuses under `declaration-file-refused/`, which must not.

/// The committed editor schema.
const EDITOR_SCHEMA: &str = include_str!("../../../schema/declaration-file.schema.json");

/// The `[project]` every case starts from.
const PROJECT: &str = "[project]\nname = \"demo\"\nrevision = \"1.0\"\n";

/// One table level of the file.
struct Level {
    name: &'static str,
    /// Where the level's `properties` sit in the schema.
    properties: &'static str,
    /// Each field the parser reads, with a document using it.
    read: Vec<(&'static str, String)>,
    /// Each field the parser refuses by name, with a document using it.
    refused: Vec<(&'static str, String)>,
    /// A document carrying something the parser does not read at this level.
    unknown: String,
}

/// A document with one declaration whose fields are `fields`.
fn declaring(fields: &str) -> String {
    format!("{PROJECT}[profiles.default]\nTOKEN = {{ {fields} }}\n")
}

/// One document per `(field, line)`, each the base followed by its line.
fn each(base: &str, fields: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    fields
        .iter()
        .map(|(field, line)| (*field, format!("{base}{line}\n")))
        .collect()
}

#[allow(clippy::too_many_lines)]
fn levels() -> Vec<Level> {
    let users = format!("{PROJECT}[users.alice]\n");
    let signing = format!("{PROJECT}[signing]\nrequired = true\n");
    let signer = format!("{signing}[signing.signers.release]\nkey = 'k'\n");
    let recovery = format!("{PROJECT}[users.alice.recovery_recipients.paper]\nkey = \"k\"\n");
    let storage = format!("{PROJECT}[storage]\n");
    let plugin = format!("{PROJECT}[age_plugins.tpm]\n");
    let recovery_key =
        format!("{PROJECT}[recovery_keys.offsite]\nrecipient = \"age1x\"\nnote = \"n\"\n");
    let rotation = format!("{PROJECT}[rotation.weekly]\nevery = \"1w\"\n");
    let scope = format!("{PROJECT}[scopes.db]\nsecrets = [\"TOKEN\"]\n");
    let defaults = format!("{PROJECT}[profiles.default.defaults]\n");
    let extract = "extract = { format = \"json\", pointer = \"/a\"";
    vec![
        Level {
            name: "top",
            properties: "/properties",
            read: vec![
                ("project", PROJECT.to_owned()),
                ("users", users.clone()),
                ("signing", signing.clone()),
                ("age_plugins", plugin.clone()),
                ("recovery_keys", recovery_key.clone()),
                ("storage", storage.clone()),
                ("rotation", rotation.clone()),
                ("profiles", format!("{PROJECT}[profiles.default]\n")),
                ("scopes", scope.clone()),
                ("keepassxc", format!("{PROJECT}[keepassxc]\n")),
                ("pass", format!("{PROJECT}[pass]\n")),
                ("secret-service", format!("{PROJECT}[secret-service]\n")),
                ("lastpass", format!("{PROJECT}[lastpass]\n")),
                ("protonpass", format!("{PROJECT}[protonpass]\n")),
                ("dashlane", format!("{PROJECT}[dashlane]\n")),
                ("bws", format!("{PROJECT}[bws]\n")),
                ("passbolt", format!("{PROJECT}[passbolt]\n")),
                ("keeper", format!("{PROJECT}[keeper]\n")),
                ("sops-file", format!("{PROJECT}[sops-file]\n")),
                ("age-dotenv", format!("{PROJECT}[age-dotenv]\n")),
                ("gopass", format!("{PROJECT}[gopass]\n")),
                ("passage", format!("{PROJECT}[passage]\n")),
                ("ejson", format!("{PROJECT}[ejson]\n")),
                ("kubernetes", format!("{PROJECT}[kubernetes]\n")),
                ("macos-keychain", format!("{PROJECT}[macos-keychain]\n")),
                ("setec", format!("{PROJECT}[setec]\n")),
                ("openbao", format!("{PROJECT}[openbao]\n")),
                ("hashicorp-vault", format!("{PROJECT}[hashicorp-vault]\n")),
                (
                    "aws-secrets-manager",
                    format!("{PROJECT}[aws-secrets-manager]\n"),
                ),
                (
                    "aws-parameter-store",
                    format!("{PROJECT}[aws-parameter-store]\n"),
                ),
                (
                    "google-secret-manager",
                    format!("{PROJECT}[google-secret-manager]\n"),
                ),
                ("azure-key-vault", format!("{PROJECT}[azure-key-vault]\n")),
                (
                    "scaleway-secret-manager",
                    format!("{PROJECT}[scaleway-secret-manager]\n"),
                ),
                ("doppler", format!("{PROJECT}[doppler]\n")),
                ("infisical", format!("{PROJECT}[infisical]\n")),
                ("fly", format!("{PROJECT}[fly]\n")),
                ("cloudflare", format!("{PROJECT}[cloudflare]\n")),
                (
                    "cloudflare-worker",
                    format!("{PROJECT}[cloudflare-worker]\n"),
                ),
                ("vercel", format!("{PROJECT}[vercel]\n")),
                ("gitlab", format!("{PROJECT}[gitlab]\n")),
                ("heroku", format!("{PROJECT}[heroku]\n")),
                ("bitwarden", format!("{PROJECT}[bitwarden]\n")),
                ("onepassword", format!("{PROJECT}[onepassword]\n")),
                ("mirrors", format!("{PROJECT}[mirrors]\n")),
                ("machines", format!("{PROJECT}[machines]\n")),
                ("services", format!("{PROJECT}[services]\n")),
                ("groups", format!("{PROJECT}[groups]\n")),
                ("organizations", format!("{PROJECT}[organizations]\n")),
                ("silos", format!("{PROJECT}[silos]\n")),
                (
                    "vault",
                    format!("{PROJECT}[vault]\nnaming_key = '{}'\n", "a".repeat(64)),
                ),
                (
                    "onboarding_hook",
                    format!("onboarding_hook='echo hello'\n{PROJECT}"),
                ),
                (
                    "enroll_hook",
                    format!("enroll_hook='echo hello'\n{PROJECT}"),
                ),
                (
                    "extra_governed_files",
                    format!("extra_governed_files=[]\n{PROJECT}"),
                ),
            ],
            refused: ["providers", "defaults", "bridge"]
                .into_iter()
                .map(|field| (field, format!("{PROJECT}[{field}]\n")))
                .collect(),
            unknown: format!("{PROJECT}[nonesuch]\n"),
        },
        Level {
            name: "project",
            properties: "/$defs/project/properties",
            read: vec![
                ("name", PROJECT.to_owned()),
                ("revision", PROJECT.to_owned()),
                ("extends", format!("{PROJECT}extends = []\n")),
                ("resolver", format!("{PROJECT}resolver = \"rust\"\n")),
                (
                    "require_reason",
                    format!("{PROJECT}require_reason = true\n"),
                ),
            ],
            refused: Vec::new(),
            unknown: format!("{PROJECT}nonesuch = \"x\"\n"),
        },
        Level {
            name: "signing",
            properties: "/properties/signing/properties",
            read: vec![("required", signing.clone()), ("signers", signer.clone())],
            refused: Vec::new(),
            unknown: format!("{signing}nonesuch = 'x'\n"),
        },
        Level {
            name: "signer",
            properties: "/properties/signing/properties/signers/additionalProperties/properties",
            read: vec![
                ("key", signer.clone()),
                (
                    "directories",
                    format!("{signer}directories = ['secrets']\n"),
                ),
            ],
            refused: Vec::new(),
            unknown: format!("{signer}nonesuch = 'x'\n"),
        },
        Level {
            name: "user",
            properties: "/$defs/user/properties",
            read: each(
                &users,
                &[
                    ("recipient", "recipient = \"age1x\""),
                    ("recipient_note", "recipient_note = \"n\""),
                    ("signing_key", "signing_key = 'k'"),
                    (
                        "signing_directories",
                        "signing_key = 'k'\nsigning_directories = ['secrets']",
                    ),
                    (
                        "recovery_recipients",
                        "recovery_recipients = { paper = { key = \"k\" } }",
                    ),
                    ("escrowed_to", "escrowed_to = ['org']"),
                    ("managed_by", "managed_by = 'org'"),
                    ("per_host", "per_host = {}"),
                    ("per_tag", "per_tag = {}"),
                ],
            ),
            refused: each(
                &users,
                &[
                    ("carries", "carries = \"x\""),
                    ("private", "private = \"x\""),
                    ("shared_with", "shared_with = \"x\""),
                ],
            ),
            unknown: format!("{users}nonesuch = \"x\"\n"),
        },
        Level {
            name: "recovery",
            properties: "/$defs/user/properties/recovery_recipients/additionalProperties/properties",
            read: vec![
                ("key", recovery.clone()),
                ("note", format!("{recovery}note = \"n\"\n")),
            ],
            refused: Vec::new(),
            unknown: format!("{recovery}nonesuch = \"x\"\n"),
        },
        Level {
            name: "storage",
            properties: "/$defs/storage/properties",
            read: each(
                &storage,
                &[
                    ("encrypted", "encrypted = \"a\""),
                    ("plaintext_outputs", "plaintext_outputs = \"b\""),
                    ("generator_records", "generator_records = \"c\""),
                ],
            ),
            refused: Vec::new(),
            unknown: format!("{storage}nonesuch = \"x\"\n"),
        },
        Level {
            name: "rotation",
            properties: "/$defs/rotationPolicy/properties",
            read: vec![
                ("every", rotation.clone()),
                ("warn", format!("{rotation}warn = \"1d\"\n")),
            ],
            refused: Vec::new(),
            unknown: format!("{rotation}nonesuch = \"x\"\n"),
        },
        Level {
            name: "age-plugin",
            properties: "/$defs/agePlugin/properties",
            read: each(
                &plugin,
                &[
                    ("interactive", "interactive = false"),
                    ("generate", "generate = [\"--generate\"]"),
                ],
            ),
            refused: Vec::new(),
            unknown: format!("{plugin}nonesuch = \"x\"\n"),
        },
        Level {
            name: "recovery-key",
            properties: "/$defs/recoveryKey/properties",
            read: vec![
                ("recipient", recovery_key.clone()),
                ("note", recovery_key.clone()),
            ],
            refused: Vec::new(),
            unknown: format!("{recovery_key}nonesuch = \"x\"\n"),
        },
        Level {
            name: "scope",
            properties: "/$defs/scope/properties",
            read: vec![
                ("secrets", scope.clone()),
                ("redact", format!("{scope}redact = true\n")),
            ],
            refused: Vec::new(),
            unknown: format!("{scope}nonesuch = \"x\"\n"),
        },
        Level {
            name: "profile-defaults",
            properties: "/$defs/profileDefaults/properties",
            read: each(
                &defaults,
                &[
                    ("inherit", "inherit = false"),
                    ("required", "required = false"),
                    ("default", "default = \"d\""),
                ],
            ),
            refused: vec![("providers", format!("{defaults}providers = []\n"))],
            unknown: format!("{defaults}nonesuch = \"x\"\n"),
        },
        Level {
            name: "declaration",
            properties: "/$defs/declaration/properties",
            read: [
                ("description", "description = \"d\"".to_owned()),
                ("required", "required = true".to_owned()),
                ("default", "default = \"d\"".to_owned()),
                ("type", "type = \"password\"".to_owned()),
                ("generate", "generate = true".to_owned()),
                ("as_path", "as_path = true".to_owned()),
                ("redact", "redact = true".to_owned()),
                ("prompt", "prompt = true".to_owned()),
                ("stored", "stored = false".to_owned()),
                ("composed", "composed = \"x\"".to_owned()),
                ("encoding", "encoding = \"hex\"".to_owned()),
                ("extract", format!("{extract} }}")),
                ("from", format!("from = \"OTHER\", {extract} }}")),
                ("variable", "variable = \"VAR\"".to_owned()),
                ("held_by", "held_by = \"alice\"".to_owned()),
                ("shared_with", "shared_with = []".to_owned()),
                ("carried_by", "carried_by = []".to_owned()),
                ("recoverable_by", "recoverable_by = []".to_owned()),
                ("shared", "shared = true".to_owned()),
                ("format", "format = \"json\"".to_owned()),
                ("sops_key", "sops_key = \"k\"".to_owned()),
                ("rotation", "rotation = \"weekly\"".to_owned()),
                ("expires", "expires = '2028-02-29'".to_owned()),
                (
                    "automatic_retirement",
                    "automatic_retirement = { after = '12h', machine_stores_only = true }"
                        .to_owned(),
                ),
                ("mode", "mode = \"0400\"".to_owned()),
                ("owner", "owner = \"root\"".to_owned()),
                ("group", "group = \"root\"".to_owned()),
                ("path", "path = '/run/test'".to_owned()),
                ("needed_for", "needed_for = \"users\"".to_owned()),
                (
                    "accept_unencrypted_boot",
                    "needed_for = \"bootloader\", accept_unencrypted_boot = true".to_owned(),
                ),
                ("delivery", "delivery = \"copy\"".to_owned()),
                ("intermediary", "intermediary = true".to_owned()),
                ("fallback", "fallback = []".to_owned()),
                ("restart_units", "restart_units = []".to_owned()),
                ("reload_units", "reload_units = []".to_owned()),
            ]
            .into_iter()
            .map(|(field, fields)| (field, declaring(&fields)))
            .collect(),
            refused: [
                "providers",
                "ref",
                "refs",
                "credentials",
                "generator",
                "needed_for_users",
            ]
            .into_iter()
            .map(|field| (field, declaring(&format!("{field} = \"x\""))))
            .collect(),
            unknown: declaring("nonesuch = \"x\""),
        },
        Level {
            name: "required",
            properties: "/$defs/declaration/properties/required/anyOf/1/properties",
            read: vec![
                (
                    "at_least_one",
                    declaring("required = { at_least_one = \"g\" }"),
                ),
                (
                    "exactly_one",
                    declaring("required = { exactly_one = [\"g\"] }"),
                ),
            ],
            refused: Vec::new(),
            unknown: declaring("required = { nonesuch = \"g\" }"),
        },
        Level {
            name: "prompt",
            properties: "/$defs/declaration/properties/prompt/anyOf/1/properties",
            read: vec![
                ("type", declaring("prompt = { type = \"line\" }")),
                ("description", declaring("prompt = { description = \"d\" }")),
            ],
            refused: Vec::new(),
            unknown: declaring("prompt = { nonesuch = \"x\" }"),
        },
        Level {
            name: "extract",
            properties: "/$defs/declaration/properties/extract/properties",
            read: vec![
                ("format", declaring(&format!("{extract} }}"))),
                ("pointer", declaring(&format!("{extract} }}"))),
            ],
            refused: Vec::new(),
            unknown: declaring(&format!("{extract}, nonesuch = \"x\" }}")),
        },
        Level {
            name: "generate",
            properties: "/$defs/generate/properties",
            read: vec![
                (
                    "files",
                    declaring("generate = { files = { PUBLIC = { output = \"public\" } } }"),
                ),
                (
                    "runtime_inputs",
                    declaring("generate = { runtime_inputs = [] }"),
                ),
                ("network", declaring("generate = { network = false }")),
                (
                    "service",
                    declaring("generate = { service = { verify = 'echo old', change = 'true' } }"),
                ),
                ("tags", declaring("generate = { tags = [\"tls\"] }")),
                (
                    "script",
                    declaring("generate = { script = 'echo hi > $out/token' }"),
                ),
                (
                    "prompts",
                    declaring("generate = { prompts = { q = { persist = true } } }"),
                ),
                (
                    "dependencies",
                    declaring("generate = { dependencies = ['OTHER'] }"),
                ),
                (
                    "validation",
                    declaring("generate = { validation = 'test -s /dev/stdin' }"),
                ),
            ],
            refused: Vec::new(),
            // Any other key is one of the type's options, so what this level does
            // not read is an option whose value no option takes.
            unknown: declaring("generate = { length = { a = 1 } }"),
        },
        Level {
            name: "service",
            properties: "/$defs/generate/properties/service/properties",
            read: [
                ("verify", ""),
                ("uses", ", uses = ['ADMIN']"),
                ("create", ", create = 'true'"),
                ("change", ", change = 'true'"),
                ("retire", ", retire = 'true'"),
                ("unattended", ", unattended = true"),
                ("network", ", network = true"),
                ("runtime_inputs", ", runtime_inputs = ['curl']"),
            ]
            .into_iter().map(|(name, extra)| {
                (
                    name,
                    declaring(&format!(
                        "generate = {{ service = {{ verify = 'echo old'{extra} }} }}"
                    )),
                )
            })
            .chain(["type", "database"].map(|name|(name,declaring("generate = { service = { type = 'postgresql', database = { host = '127.0.0.1', port = 5432, logins = ['blue'] } } }"))))
            .collect(),
            refused: Vec::new(),
            unknown: declaring("generate = { service = { verify = 'echo old', typo = true } }"),
        },
        Level {
            name: "service-database",
            properties: "/$defs/generate/properties/service/properties/database/properties",
            read: ["host","port","logins","name","administrator","account"].map(|field| {
                let (client, extra)=match field {
                    "name" => ("postgresql",", name = 'postgres'"),
                    "account" => ("mariadb",", account = '127.0.%'"),
                    "administrator" => ("postgresql",", administrator = 'carol'"),
                    _ => ("postgresql",""),
                };
                (field,declaring(&format!("generate = {{ service = {{ type = '{client}', database = {{ host = '127.0.0.1', port = 5432, logins = ['blue']{extra} }} }} }}")))
            }).into(),
            refused: Vec::new(),
            unknown: declaring("generate = { service = { type = 'postgresql', database = { host = '127.0.0.1', port = 5432, logins = ['blue'], typo = true } } }"),
        },
        Level {
            name: "generate-file",
            properties: "/$defs/generate/properties/files/additionalProperties/properties",
            read: vec![
                (
                    "output",
                    declaring("generate = { files = { PUBLIC = { output = \"public\" } } }"),
                ),
                (
                    "secret",
                    declaring("generate = { files = { PUBLIC = { secret = false } } }"),
                ),
            ],
            refused: Vec::new(),
            unknown: declaring("generate = { files = { PUBLIC = { nonesuch = \"x\" } } }"),
        },
    ]
}

fn editor_schema() -> serde_json::Value {
    serde_json::from_str(EDITOR_SCHEMA).expect("the editor schema parses")
}

/// The schema's property names at a pointer: those it describes, and those it
/// forbids with `false`.
fn schema_fields(schema: &serde_json::Value, pointer: &str) -> (Vec<String>, Vec<String>) {
    let properties = schema
        .pointer(pointer)
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| panic!("the editor schema has no properties at {pointer}"));
    let (forbidden, described): (Vec<_>, Vec<_>) = properties
        .iter()
        .partition(|(_, subschema)| **subschema == serde_json::Value::Bool(false));
    let mut described: Vec<String> = described
        .into_iter()
        .map(|(name, _)| name.clone())
        .collect();
    let mut forbidden: Vec<String> = forbidden
        .into_iter()
        .map(|(name, _)| name.clone())
        .collect();
    described.sort();
    forbidden.sort();
    (described, forbidden)
}

fn sorted(fields: &[(&'static str, String)]) -> Vec<String> {
    let mut names: Vec<String> = fields
        .iter()
        .map(|(field, _)| (*field).to_owned())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The parser's refusal code for a document, or `None` when it reads it.
fn parser_refusal(text: &str) -> Option<&'static str> {
    safix_core::declaration_file::parse(text)
        .err()
        .map(|error| error.code().as_str())
}

/// Write one case to the corpus the flake's schema check validates.
fn corpus(directory: &str, label: &str, text: &str) {
    if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
        let directory = std::path::Path::new(&root).join(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("{label}.toml")), text).unwrap();
    }
}

#[test]
fn the_editor_schema_names_the_fields_the_parser_reads_at_every_level() {
    let schema = editor_schema();
    for level in levels() {
        let (described, forbidden) = schema_fields(&schema, level.properties);
        assert_eq!(
            described,
            sorted(&level.read),
            "{}: the schema describes other fields than the parser reads",
            level.name
        );
        assert_eq!(
            forbidden,
            sorted(&level.refused),
            "{}: the schema forbids other fields than the parser refuses by name",
            level.name
        );
        for (field, text) in &level.read {
            assert_eq!(
                parser_refusal(text),
                None,
                "{}: the parser does not read `{field}`:\n{text}",
                level.name
            );
            corpus("declaration-file", &format!("{}-{field}", level.name), text);
        }
        for (field, text) in &level.refused {
            assert_eq!(
                parser_refusal(text),
                Some("safix::declaration_field_refused"),
                "{}: the parser does not refuse `{field}` by name:\n{text}",
                level.name
            );
            corpus(
                "declaration-file-refused",
                &format!("{}-{field}", level.name),
                text,
            );
        }
        assert_eq!(
            parser_refusal(&level.unknown),
            Some("safix::declaration_invalid"),
            "{}: the parser reads a field it should not know:\n{}",
            level.name,
            level.unknown
        );
        corpus(
            "declaration-file-refused",
            &format!("{}-unknown", level.name),
            &level.unknown,
        );
    }
}

/// The values of one enumeration in the schema.
fn schema_enum(schema: &serde_json::Value, pointer: &str) -> Vec<String> {
    schema
        .pointer(pointer)
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("the editor schema has no enumeration at {pointer}"))
        .iter()
        .map(|value| value.as_str().expect("an enumerated string").to_owned())
        .collect()
}

#[test]
fn the_editor_schema_enumerates_the_values_the_parser_reads() {
    let schema = editor_schema();
    let declaration = "/$defs/declaration/properties";

    let types = schema_enum(&schema, &format!("{declaration}/type/enum"));
    let known: Vec<String> = safix_core::model::TypedKind::ALL
        .iter()
        .map(|kind| kind.as_str().to_owned())
        .chain(
            safix_core::key_format::KeyType::ALL
                .iter()
                .map(|kind| kind.as_str().to_owned()),
        )
        .collect();
    assert_eq!(
        types, known,
        "the schema's types are not the generated and the converted ones"
    );

    for format in schema_enum(&schema, &format!("{declaration}/format/enum")) {
        if safix_core::key_format::KeyEncoding::from_name(&format).is_some() {
            continue;
        }
        serde_json::from_value::<safix_core::ciphertext::Format>(serde_json::Value::String(
            format.clone(),
        ))
        .unwrap_or_else(|_| panic!("`{format}` is not a ciphertext format"));
    }

    let cases = [
        ("type", format!("{declaration}/type/enum")),
        ("format", format!("{declaration}/format/enum")),
        ("encoding", format!("{declaration}/encoding/enum")),
    ];
    for (field, pointer) in &cases {
        for value in schema_enum(&schema, pointer) {
            let text = declaring(&format!("{field} = \"{value}\""));
            assert_eq!(parser_refusal(&text), None, "{field} = {value}:\n{text}");
            corpus("declaration-file", &format!("value-{field}-{value}"), &text);
        }
    }
    for value in schema_enum(
        &schema,
        &format!("{declaration}/extract/properties/format/enum"),
    ) {
        let pointer = if value == "ini" { "/s/k" } else { "/a" };
        let text = declaring(&format!(
            "extract = {{ format = \"{value}\", pointer = \"{pointer}\" }}"
        ));
        assert_eq!(parser_refusal(&text), None, "extract.format = {value}");
        corpus("declaration-file", &format!("value-extract-{value}"), &text);
    }
    for value in schema_enum(
        &schema,
        &format!("{declaration}/prompt/anyOf/1/properties/type/enum"),
    ) {
        let text = declaring(&format!("prompt = {{ type = \"{value}\" }}"));
        assert_eq!(parser_refusal(&text), None, "prompt.type = {value}");
        corpus("declaration-file", &format!("value-prompt-{value}"), &text);
    }
    for value in schema_enum(&schema, "/$defs/project/properties/resolver/enum") {
        let text = format!("{PROJECT}resolver = \"{value}\"\n");
        assert_eq!(parser_refusal(&text), None, "resolver = {value}");
        corpus(
            "declaration-file",
            &format!("value-resolver-{value}"),
            &text,
        );
    }
}

/// Documents the parser reads whose shape is not one field at one level.
#[test]
fn shapes_the_parser_reads_the_editor_schema_accepts() {
    let cases = [
        (
            "require-reason-false",
            format!("{PROJECT}require_reason = false\n"),
        ),
        (
            "require-reason-agents",
            format!("{PROJECT}require_reason = \"agents\"\n"),
        ),
        ("required-false", declaring("required = false")),
        (
            "required-both-groups",
            declaring("required = { at_least_one = [\"a\", \"b\"], exactly_one = \"c\" }"),
        ),
        ("generate-false", declaring("generate = false")),
        (
            "conversion",
            declaring("type = \"x509_certificate\", from = \"OTHER\", format = \"der\""),
        ),
        (
            "generate-options",
            declaring(
                "type = \"password\", generate = { length = 32, charset = \"alnum\", symbols = false, words = [\"a\"] }",
            ),
        ),
        (
            "kebab-key",
            format!("{PROJECT}[profiles.default]\napi-key = {{}}\n"),
        ),
        (
            "profile-table",
            format!("{PROJECT}[profiles.production.TOKEN]\ndescription = \"d\"\n"),
        ),
        (
            "rotation-units",
            format!("{PROJECT}[rotation.a]\nevery = \"12h\"\n[rotation.b]\nevery = \"90d\"\n"),
        ),
    ];
    for (label, text) in &cases {
        assert_eq!(parser_refusal(text), None, "{label}:\n{text}");
        corpus("declaration-file", &format!("shape-{label}"), text);
    }
}

/// Documents the parser refuses for their shape alone, which the editor schema
/// must refuse too.
#[test]
fn shapes_the_parser_refuses_the_editor_schema_refuses() {
    let cases = [
        ("no-project", String::new()),
        (
            "revision",
            "[project]\nname = \"demo\"\nrevision = \"2.0\"\n".to_owned(),
        ),
        ("resolver", format!("{PROJECT}resolver = \"go\"\n")),
        (
            "require-reason",
            format!("{PROJECT}require_reason = \"sometimes\"\n"),
        ),
        ("user-name", format!("{PROJECT}[users.Alice]\n")),
        (
            "recovery-without-key",
            format!("{PROJECT}[users.alice.recovery_recipients.paper]\nnote = \"n\"\n"),
        ),
        (
            "every-zero",
            format!("{PROJECT}[rotation.a]\nevery = \"0d\"\n"),
        ),
        (
            "every-leading-zero",
            format!("{PROJECT}[rotation.a]\nevery = \"01d\"\n"),
        ),
        (
            "every-unit",
            format!("{PROJECT}[rotation.a]\nevery = \"1m\"\n"),
        ),
        (
            "scope-empty",
            format!("{PROJECT}[scopes.db]\nsecrets = []\n"),
        ),
        (
            "scope-twice",
            format!("{PROJECT}[scopes.db]\nsecrets = [\"A\", \"A\"]\n"),
        ),
        (
            "key-separator",
            format!("{PROJECT}[profiles.default]\n\"api--key\" = {{}}\n"),
        ),
        (
            "key-trailing",
            format!("{PROJECT}[profiles.default]\n\"key-\" = {{}}\n"),
        ),
        (
            "key-mixed",
            format!("{PROJECT}[profiles.default]\nApi = {{}}\n"),
        ),
        ("type-conversion", declaring("type = \"pkcs12\"")),
        ("type-unknown", declaring("type = \"nonesuch\"")),
        ("format-unknown", declaring("format = \"xml\"")),
        ("encoding", declaring("encoding = \"base32\"")),
        (
            "extract-format",
            declaring("extract = { format = \"yaml\", pointer = \"/a\" }"),
        ),
        (
            "extract-without-pointer",
            declaring("extract = { format = \"json\" }"),
        ),
        ("variable", declaring("variable = \"1X\"")),
        ("description-number", declaring("description = 1")),
        ("required-empty", declaring("required = {}")),
        (
            "required-group-name",
            declaring("required = { at_least_one = \"G\" }"),
        ),
        ("generate-string", declaring("generate = \"yes\"")),
        (
            "service-needs-verify",
            declaring(r#"generate = { service = { change = "true" } }"#),
        ),
        (
            "service-mixed",
            declaring(r#"generate = { service = { type = "postgresql", verify = "true" } }"#),
        ),
        (
            "files-key",
            declaring("generate = { files = { \"a--b\" = {} } }"),
        ),
    ];
    for (label, text) in &cases {
        assert!(
            parser_refusal(text).is_some(),
            "{label}: the parser reads what the case says it refuses:\n{text}"
        );
        corpus("declaration-file-refused", &format!("shape-{label}"), text);
    }
}

/// A storage root's shape is judged when the file is resolved rather than
/// parsed, and the editor schema states it as a pattern.
#[test]
fn storage_roots_the_resolver_refuses_the_editor_schema_refuses() {
    let resolves = |root: &str| {
        let text = format!(
            "{PROJECT}[users.alice]\nrecipient = \"age1fixturedeclaaa0000000000000000000000000000000000000000000000\"\n\
             [storage]\nencrypted = \"{root}\"\n"
        );
        let directory = std::env::temp_dir().join(format!(
            "safix-storage-root-{}-{}",
            std::process::id(),
            root.replace(['/', '.'], "_")
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("safix.toml");
        std::fs::write(&path, &text).unwrap();
        let resolved = safix_core::declaration_file::load(&path, &directory)
            .and_then(|declarations| safix_core::declaration_file::resolve(&declarations));
        std::fs::remove_dir_all(&directory).unwrap();
        (resolved.is_ok(), text)
    };
    for root in ["vault", "secrets/safix", "a//b"] {
        let (ok, text) = resolves(root);
        assert!(ok, "the resolver refuses the storage root `{root}`");
        corpus(
            "declaration-file",
            &format!("storage-root-{}", root.replace('/', "_")),
            &text,
        );
    }
    for (label, root) in [
        ("empty", ""),
        ("absolute", "/srv"),
        ("trailing", "secrets/"),
        ("parent", "a/../b"),
        ("leading-parent", "../b"),
    ] {
        let (ok, text) = resolves(root);
        assert!(!ok, "the resolver accepts the storage root `{root}`");
        corpus(
            "declaration-file-refused",
            &format!("storage-root-{label}"),
            &text,
        );
    }
}
