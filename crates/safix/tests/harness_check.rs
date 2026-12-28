//! The harness shown to work, and its one stub shown to assert.
//!
//! A fixture that silently built nothing would make every test below it green
//! for the wrong reason, so the fixture is exercised on its own: a key minted
//! here, a value written and read through the real sops, and the stubbed
//! evaluator observed to refuse an attribute the runtime does not name.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod harness;

use std::process::Command;

use harness::{ALICE_FILE, Fixture, nix_stub};

/// The fixture mints a key, writes a value through the real sops, and reads it
/// back.
#[test]
fn the_fixture_stands_up_a_repository_with_real_backends() {
    let fixture = Fixture::new();

    assert!(
        fixture.alice.starts_with("age1"),
        "alice's recipient is minted"
    );
    assert!(fixture.bob.starts_with("age1"), "bob's recipient is minted");
    assert_ne!(
        fixture.alice, fixture.bob,
        "the two are distinct identities"
    );

    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    assert_eq!(
        fixture.value(ALICE_FILE, "api-token"),
        "fixture-value-for-api-token",
        "the fixture value round-trips through sops"
    );
    assert!(
        fixture.read(ALICE_FILE).contains("ENC[AES256_GCM"),
        "the file holds sops ciphertext"
    );
    assert_eq!(
        fixture.subject("HEAD"),
        format!("fixture: {ALICE_FILE}"),
        "the fixture committed the file it wrote"
    );
    assert_eq!(fixture.status(), "", "the fixture leaves a clean tree");
}

/// The raw age helpers mint distinct SSH keys and declare an entry the
/// command reads as raw age.
#[test]
fn the_raw_age_helpers_mint_keys_and_place_an_age_entry() {
    let mut fixture = Fixture::new();
    let first = fixture.ssh_recipient();
    let second = fixture.ssh_recipient();
    assert!(first.starts_with("ssh-ed25519 AAAA"), "{first}");
    assert!(second.starts_with("ssh-ed25519 AAAA"), "{second}");
    assert_ne!(first, second, "each call mints a key of its own");

    let file = fixture.place_raw_age("alice", "deploy-key");
    assert_eq!(file, "secrets/safix/users/alice/deploy-key.age");
    let listing = fixture.run(&["list", "alice"]).expect_success("list");
    listing.says("deploy-key");
    listing.says(&file);
}

/// The stub answers the attributes the runtime declares.
#[test]
fn the_evaluator_stub_answers_what_the_runtime_reads() {
    let fixture = Fixture::new();
    let listing = fixture.run(&["list", "alice"]).expect_success("list");
    listing.says("api-token");
    listing.says(ALICE_FILE);
}

/// A rename of an attribute fails in the suite rather than at an operator's
/// terminal.
///
/// The drill for the whole harness: the stub is asked for an attribute the
/// runtime does not name, and must refuse rather than answer.
#[test]
fn the_evaluator_stub_refuses_an_attribute_the_runtime_does_not_name() {
    let fixture = Fixture::new();
    let command = fixture.command(&["list", "alice"]);
    let stub = command.get_program().to_owned();
    drop(command);

    let mut probe = harness::confined(nix_stub());
    probe
        .arg("eval")
        .arg("--json")
        .arg(format!("{}#safix.lib.placementz", fixture.repo.display()))
        .env("SAFIX_REPO_ROOT", &fixture.repo);
    let refused = probe.output().unwrap();
    assert!(
        !refused.status.success(),
        "a renamed attribute was answered"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("unexpected attribute"),
        "the stub does not say which attribute it refused"
    );

    let mut mode = harness::confined(nix_stub());
    mode.arg("eval")
        .arg("--raw")
        .arg(format!("{}#safix.lib.placements", fixture.repo.display()))
        .env("SAFIX_REPO_ROOT", &fixture.repo);
    let refused = mode.output().unwrap();
    assert!(
        !refused.status.success(),
        "an attribute read in the wrong mode was answered"
    );

    assert!(
        stub.to_string_lossy().ends_with("safix"),
        "the fixture drives the built binary"
    );
}

/// No program a run executes inherits the master of the terminal it is on.
///
/// A program holding the master could type into the terminal and read what is
/// shown on it, so a test that a child is kept off the operator's terminal
/// would be judged on an arrangement no operator has. Read from the
/// descriptors of `sops` and of a generator, the second only where the envelope
/// runs. Drill: opening the master without close-on-exec in
/// `harness::terminal_master` turns this red on both.
#[test]
#[cfg(target_os = "linux")]
fn a_run_on_a_terminal_hands_its_programs_no_master() {
    use std::os::unix::fs::PermissionsExt as _;

    const LIST: &str = "for fd in /proc/self/fd/*; do readlink \"$fd\" || :; done";
    let mut fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let listed = fixture.scratch("sops-descriptors");
    let sops = fixture.scratch("listing-sops");
    std::fs::write(
        &sops,
        format!(
            "#!/bin/sh\n{{ {LIST}; }} >>'{}'\nexec '{}' \"$@\"\n",
            listed.display(),
            harness::real_sops()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o700)).unwrap();
    let environment = [("SAFIX_SOPS", sops.to_str().unwrap())];

    fixture
        .run_with_a_controlling_terminal(&["get", "alice", "api-token"], "", &environment)
        .expect_success("get on a terminal");
    let held = std::fs::read_to_string(&listed).unwrap();
    assert!(
        held.contains("/dev/null") || held.contains("pipe:"),
        "{held}"
    );
    assert!(!held.contains("ptmx"), "sops holds the master:\n{held}");

    if !harness::envelope_or_skip() {
        return;
    }
    fixture.seed_generator(
        "listing",
        ALICE_FILE,
        &[],
        &serde_json::json!({
            "dependencies": [], "description": null,
            "files": {}, "prompts": {}, "share": false,
            "network": false,
            "runtimeInputs": ["coreutils"],
            "script": format!("{{ {LIST}; }} >\"$out/listing\""),
            "validation": null,
        }),
    );
    fixture
        .run_with_a_controlling_terminal(&["generate", "alice", "listing"], "", &[])
        .expect_success("generate on a terminal");
    let held = fixture.value(ALICE_FILE, "listing");
    assert!(held.contains("listing"), "{held}");
    assert!(
        !held.contains("ptmx"),
        "the generator holds the master:\n{held}"
    );
}

/// The operator's own places, each of which some tool the suite starts reads.
const OPERATORS: [&str; 60] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "PASSWORD_STORE_DIR",
    "PASSWORD_STORE_KEY",
    "GOPASS_HOMEDIR",
    "PASSAGE_DIR",
    "PASSAGE_IDENTITIES_FILE",
    "GNUPGHOME",
    "GPG_AGENT_INFO",
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "KUBECONFIG",
    "AWS_PROFILE",
    "AWS_SECRET_ACCESS_KEY",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "SCW_SECRET_KEY",
    "VAULT_TOKEN",
    "BAO_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "BW_SESSION",
    "BWS_ACCESS_TOKEN",
    "LPASS_HOME",
    "FLY_API_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "GITLAB_TOKEN",
    "HEROKU_API_KEY",
    "DOPPLER_TOKEN",
    "INFISICAL_TOKEN",
    "AWS_CONFIG_FILE",
    "AWS_SESSION_TOKEN",
    "AWS_ENDPOINT_URL",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "GCLOUD_PROJECT",
    "CLOUDSDK_CONFIG",
    "CLOUDSDK_CORE_PROJECT",
    "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
    "AZURE_CONFIG_DIR",
    "ARM_CLIENT_SECRET",
    "SCW_ACCESS_KEY",
    "SCW_CONFIG_PATH",
    "SCW_PROFILE",
    "VAULT_ADDR",
    "VAULT_NAMESPACE",
    "BAO_ADDR",
    "DOPPLER_CONFIG_DIR",
    "DOPPLER_PROJECT",
    "INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN",
    "INFISICAL_API_URL",
    "FLY_ACCESS_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "CF_API_TOKEN",
    "VERCEL_TOKEN",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
    "AGE_PASSPHRASE",
];

/// What an operator's variable holds in the run below, and no child may see.
const DECOY: &str = "/safix-decoy";

/// No program a test starts, by itself or through safix, inherits a directory,
/// a store, an agent or an account of whoever runs the suite.
///
/// The test runs itself again with a decoy in every such variable, since a
/// test cannot change its own environment, and that run reads what its
/// children were given.
// Drill: dropping "PASSWORD_STORE_" from `is_the_operators`, or starting
// `safix` with `Command::new`, turns this red naming the variable.
#[test]
fn no_child_sees_the_operators_own_environment() {
    const NAME: &str = "no_child_sees_the_operators_own_environment";
    const INNER: &str = "SAFIX_TEST_DECOYS";
    if std::env::var_os(INNER).is_none() {
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", NAME, "--nocapture"]).env(INNER, "1");
        for variable in OPERATORS {
            again.env(variable, format!("{DECOY}/{variable}"));
        }
        let ran = again.output().unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(ran.status.success(), "{said}");
        assert!(
            said.contains("1 passed"),
            "the decoy run ran nothing: {said}"
        );
        return;
    }

    assert!(
        std::env::vars().any(|(_, value)| value.starts_with(DECOY)),
        "no decoy reached this run"
    );
    let clean = |who: &str, environment: &str| {
        assert!(
            environment.lines().any(|line| line.starts_with("PATH=")),
            "{who} printed no environment: {environment}"
        );
        assert!(!environment.contains(DECOY), "{who}: {environment}");
    };
    let direct = harness::confined("env").output().unwrap();
    clean("a program", &String::from_utf8_lossy(&direct.stdout));

    let mut fixture = Fixture::new();
    fixture.seed_output("token", ALICE_FILE);
    fixture
        .set("alice", "token", "fixture-token")
        .expect_success("seeding the entry the runs deliver");
    let words = ["run", "--only", "token", "alice", "--", "env"];
    let scratch = format!("HOME={}", fixture.work.display());
    for (who, run) in [
        ("a child of safix", fixture.run_env(&words, None, &[])),
        (
            "a child of safix at a terminal",
            fixture.run_sync(&words, "", &[]),
        ),
    ] {
        let run = run.expect_success(who);
        let environment = String::from_utf8_lossy(&run.stdout).into_owned();
        clean(who, &environment);
        assert!(
            environment.lines().any(|line| line.starts_with(&scratch)),
            "{who} has a home outside its fixture: {environment}"
        );
    }
}
