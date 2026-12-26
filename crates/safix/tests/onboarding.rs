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
