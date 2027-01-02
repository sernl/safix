//! From a repository holding only `.env` and a person holding no identity to
//! a process running with the values, in three commands.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::Fixture;

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

fn empty_project() -> Fixture {
    let fixture = Fixture::new();
    fixture.write(
        "safix.toml",
        &format!(
            "[users.alice]\nrecipient = {:?}\n\n[profiles.default] # keep this\n",
            fixture.alice
        ),
    );
    fixture.git(&["add", "safix.toml"]);
    fixture.git(&["commit", "-qm", "declare alice"]);
    fixture
}

#[test]
fn add_stores_once_and_refuses_a_second_value() {
    let f = empty_project();
    let before = f.git(&["rev-parse", "HEAD"]);
    let args = ["add", "alice", "API_TOKEN"];
    f.run_env(&args, Some("first\nsecond"), &[NO_NIX])
        .expect_success("add")
        .silent_about("first");
    assert_eq!(f.git(&["rev-parse", "HEAD^"]), before);
    assert!(f.read("safix.toml").contains("# keep this"));
    f.run_env(&args, Some("replacement"), &[NO_NIX])
        .expect_refusal("already declared")
        .says("safix set");
    let got = f.run_env(&["get", "alice", "api_token"], None, &[NO_NIX]);
    assert_eq!(got.expect_success("get").stdout, b"first\nsecond");
    assert!(f.git(&["status", "--porcelain"]).is_empty());
}

#[test]
fn add_rolls_back_a_refused_commit_and_an_empty_pipe() {
    let f = empty_project();
    let before = f.git(&["rev-parse", "HEAD"]);
    let args = ["add", "alice", "api_token"];
    f.run_env(&args, Some(""), &[NO_NIX]).expect_refusal("empty pipe");
    assert!(f.git(&["status", "--porcelain"]).is_empty());
    f.write(".git/hooks/pre-commit", "#!/bin/sh\nexit 1\n");
    std::fs::set_permissions(
        f.repo.join(".git/hooks/pre-commit"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    f.run_env(&args, Some("rejected"), &[NO_NIX])
        .expect_refusal("commit refused")
        .says("commit");
    assert_eq!(f.git(&["rev-parse", "HEAD"]), before);
    assert!(f.git(&["status", "--porcelain"]).is_empty());
}

#[test]
fn three_commands_from_a_dotenv_to_a_running_process() {
    let fixture = Fixture::new();
    fixture.git(&["rm", "-q", ".sops.yaml"]);
    fixture.git(&["commit", "-q", "-m", "nothing declared"]);
    std::fs::write(
        fixture.repo.join(".env"),
        "API_KEY=key-canary-1\nNodeEnv='node-canary-2'\n",
    )
    .unwrap();

    let custody = fixture.work.join("custody");
    std::fs::create_dir_all(&custody).unwrap();
    std::fs::set_permissions(
        &custody,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let identity = custody.join("keys.txt");
    let identity = identity.to_str().unwrap();
    let environment = [
        NO_NIX,
        ("SAFIX_AGE_KEY_FILE", identity),
        ("SOPS_AGE_KEY_FILE", identity),
    ];

    let mut output = fixture
        .run_env(&["init", "--from", ".env", "--yes"], None, &environment)
        .expect_success("init")
        .combined();
    // The identity minted is hybrid, so every step below runs over a hybrid
    // recipient: sops wrapping to it on import and unwrapping on run.
    assert!(
        std::fs::read_to_string(identity)
            .unwrap()
            .contains("AGE-SECRET-KEY-PQ-1"),
        "init did not mint a hybrid identity"
    );
    assert!(
        output.contains("hybrid post-quantum identity minted"),
        "init's plan did not name the hybrid kind:\n{output}"
    );

    // An entry named apart from the variable it delivers, as a person who
    // renamed it would leave it: the import finds it by the variable the
    // contract names, and a reading that guessed the entry from the key would
    // not.
    let declarations = fixture.repo.join("safix.toml");
    let scaffolded = std::fs::read_to_string(&declarations).unwrap();
    let renamed = scaffolded.replacen("API_KEY = {}", "api = { variable = \"API_KEY\" }", 1);
    assert_ne!(
        renamed, scaffolded,
        "init did not declare API_KEY:\n{scaffolded}"
    );
    std::fs::write(&declarations, renamed).unwrap();
    fixture.git(&["commit", "-q", "-am", "name the entry"]);

    output.push_str(
        &fixture
            .run_env(
                &["import", ".env", "--delete-source", "--yes"],
                None,
                &environment,
            )
            .expect_success("import")
            .combined(),
    );
    let mut run = vec!["run", "--all"];
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        run.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    run.extend_from_slice(&["--", "sh", "-c", "printf '%s|%s' \"$API_KEY\" \"$NodeEnv\""]);
    let ran = fixture
        .run_env(&run, None, &environment)
        .expect_success("run");

    assert_eq!(
        String::from_utf8(ran.stdout.clone()).unwrap(),
        "key-canary-1|node-canary-2"
    );
    assert!(!fixture.repo.join(".env").exists());
    output.push_str(&ran.stderr);
    output.push_str(&fixture.git(&["log", "--all", "-p", "--format=%B"]));
    assert!(!output.contains("canary"), "a value escaped:\n{output}");
}
