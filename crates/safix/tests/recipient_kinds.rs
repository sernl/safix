//! The recipient kinds beyond X25519 and the card: declared age plugins, tagged
//! recipients and RSA host keys, driven through the real tools that encrypt
//! and decrypt with them.
//!
//! # What runs for real, and what stands in
//!
//! The TPM path is age-plugin-tpm itself, against the software TPM it carries
//! (`_AGE_TPM_SIMULATOR=1`). The simulator starts from the same seed in every
//! process, so a key one process generates is opened by the next, which is what
//! lets the generator safix runs, the sops that re-wraps and the sops that
//! proves be three processes. What it does not stand for is a TPM's own
//! hierarchy, its lockout or a PIN.
//!
//! The FIDO2 path is `tests/support/age-plugin-stub.rs` under the name
//! `age-plugin-fido2-hmac`: the plugin protocol with no device behind it, held
//! to the protocol by the real sops that encrypts and decrypts through it.
//!
//! The tagged path is real age and real sops with the `age-plugin-tagtest`
//! age ships, whose default identity opens what is wrapped to its fixed
//! recipient. The suite runs whole under age 1.3.2 and again under 1.4.0, so
//! each tagged test asserts the refusal under the first and the round trip
//! under the second, by the version the age on `PATH` reports.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use harness::{ALICE_FILE, Fixture};
use serde_json::json;

/// The recipient `age-plugin-tagtest` decrypts with its default identity.
const TAGTEST: &str = "age1tag1qwe0kafsjrar4txm6heqnhpfuggzr0gvznz7fvygxrlq90u5mq2pysxtw6h";

/// The plugin stub, as the suite built it or as a check names it.
fn age_plugin_stub() -> String {
    std::env::var("SAFIX_TEST_AGE_PLUGIN_STUB")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_safix-age-plugin-stub").to_owned())
}

/// A `PATH` with the plugin stub on it as `age-plugin-<name>`, ahead of
/// everything this process found.
fn path_with_stub(fixture: &Fixture, name: &str) -> String {
    let directory = fixture.work.join("plugin-bin");
    std::fs::create_dir_all(&directory).unwrap();
    let link = directory.join(format!("age-plugin-{name}"));
    if !link.exists() {
        std::os::unix::fs::symlink(age_plugin_stub(), &link).unwrap();
    }
    format!(
        "{}:{}",
        directory.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

/// The first `name` on this process's `PATH`.
fn on_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("{name} is not on PATH"))
}

/// The `major.minor` of the age on `PATH`.
fn age_version() -> (u64, u64) {
    let output = harness::confined("age").arg("--version").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let mut parts = text.trim().trim_start_matches('v').split('.');
    let major = parts.next().unwrap().parse().unwrap();
    let minor = parts.next().unwrap().parse().unwrap();
    (major, minor)
}

/// alice's file held to alice and one more recipient: its audience, and the
/// creation rule the regenerated policy re-wraps it by.
fn widen_alice(fixture: &mut Fixture, recipient: &str) {
    let alice = fixture.alice.clone();
    fixture.set_audience(ALICE_FILE, &["alice"], &[&alice, recipient]);
    grant_alice(fixture, recipient);
}

/// alice's creation rule granting `entry` beside her own key: a key itself, or
/// the alias of an anchor the regenerated policy will carry once an enrollment
/// has declared it, such as `*alice_recovery_0` for her first recovery key.
fn grant_alice(fixture: &Fixture, entry: &str) {
    std::fs::write(
        fixture.work.join("rules.txt"),
        format!(
            "creation_rules:\n  - path_regex: ^secrets/safix/users/alice/[^/]*\\.yaml$\n    \
             key_groups:\n      - age:\n          - *alice\n          - {entry}\n  \
             - path_regex: ^secrets/safix/shared/alice,bob/[^/]*\\.yaml$\n    \
             key_groups:\n      - age:\n          - *alice\n          - *bob\n"
        ),
    )
    .unwrap();
}

/// Decrypt alice's file with one identity file and nothing else, as the proof
/// does, and say whether it opened.
fn opens_with(fixture: &Fixture, identity: &Path, extra: &[(&str, &str)]) -> bool {
    let mut command = harness::confined("sops");
    command
        .args(["-d"])
        .arg(fixture.repo.join(ALICE_FILE))
        .env("SOPS_AGE_KEY_FILE", identity)
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_SSH_PRIVATE_KEY_FILE")
        .env("HOME", fixture.work.join("nobody"));
    for (name, value) in extra {
        command.env(name, value);
    }
    command.output().unwrap().status.success()
}

/// `safix enroll` with the card's tools pointed at the card stub, as the
/// harness requires of every enrollment run, and `extra` after them.
fn enroll(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) -> harness::Run {
    let mut environment = fixture.card_env();
    environment.extend(
        extra
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let pairs: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    fixture.run_env(arguments, None, &pairs)
}

// ── a TPM, through the real plugin ─────────────────────────────────────────

#[cfg(target_os = "linux")]
mod tpm {
    use super::*;

    const SIMULATOR: (&str, &str) = ("_AGE_TPM_SIMULATOR", "1");

    /// What `age-plugin-tpm --generate` prints against the simulator.
    fn generated(arguments: &[&str]) -> String {
        let output = harness::confined("age-plugin-tpm")
            .args(arguments)
            .env(SIMULATOR.0, SIMULATOR.1)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "age-plugin-tpm {arguments:?} failed"
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn recipient_of(text: &str) -> String {
        text.lines()
            .find_map(|line| line.strip_prefix("# Recipient: "))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn declare_tpm(fixture: &Fixture) {
        fixture.set_age_plugins(&json!({
            "tpm": { "interactive": false, "generate": ["--generate", "--tpm-recipient"] }
        }));
    }

    #[test]
    fn a_tpm_key_enrolls_through_its_generator_and_opens_the_file_alone() {
        let fixture = Fixture::new();
        fixture.seed_declarations();
        fixture
            .set("alice", "mail-password", "held-before-the-tpm")
            .expect_success("giving alice something to hold");
        declare_tpm(&fixture);
        // The key is made by the generator safix runs, so the rule grants it by
        // the anchor the enrollment's edit gives it rather than by its value.
        grant_alice(&fixture, "*alice_recovery_0");
        let identity_file = fixture.card_identity_file();
        let keyfile = identity_file.to_string_lossy().into_owned();

        let run = enroll(
            &fixture,
            &["enroll", "alice", "--plugin", "tpm"],
            &[SIMULATOR, ("SAFIX_AGE_KEY_FILE", &keyfile)],
        );
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        run.says("The proof passed");

        let appended = std::fs::read_to_string(&identity_file).unwrap();
        let line = appended
            .lines()
            .find(|line| line.starts_with("AGE-PLUGIN-TPM-1"))
            .expect("no identity line was appended");
        let recipient = recipient_of(&appended);
        assert!(recipient.starts_with("age1tpm1"), "{recipient}");
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(
            !stdout.contains(line) && !run.stderr.contains(line),
            "the identity line reached the screen"
        );

        let declaration = fixture.declaration_text("alice");
        assert!(declaration.contains(&recipient), "{declaration}");
        let anchor = format!("tpm-{}", &recipient["age1tpm1".len().."age1tpm1".len() + 8]);
        assert!(declaration.contains(&anchor), "{declaration}");
        assert!(
            fixture
                .message("HEAD")
                .contains("enroll the age-plugin-tpm key")
        );

        // The file was re-wrapped to the key, and the key alone opens it.
        let only = fixture.work.join("tpm-only.txt");
        std::fs::write(&only, format!("{line}\n")).unwrap();
        assert!(opens_with(&fixture, &only, &[SIMULATOR]));
    }

    #[test]
    fn a_tagged_tpm_key_is_refused_before_anything_is_written() {
        let mut fixture = Fixture::new();
        fixture.seed_declarations();
        fixture
            .set("alice", "mail-password", "held-before-the-tpm")
            .expect_success("giving alice something to hold");
        declare_tpm(&fixture);
        let text = generated(&["--generate"]);
        let recipient = recipient_of(&text);
        assert!(recipient.starts_with("age1tag1"), "{recipient}");
        let identity = fixture.work.join("tpm-tagged.txt");
        std::fs::write(&identity, &text).unwrap();
        widen_alice(&mut fixture, &recipient);
        let head = fixture.head();
        let declaration = fixture.declaration_text("alice");
        let keyfile = fixture.card_identity_file().to_string_lossy().into_owned();

        let run = enroll(
            &fixture,
            &[
                "enroll",
                "alice",
                "--plugin",
                "tpm",
                "--identity",
                &identity.to_string_lossy(),
            ],
            &[SIMULATOR, ("SAFIX_AGE_KEY_FILE", &keyfile)],
        );
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        run.says("cannot open the files this tagged");
        run.says("No release of age-plugin-tpm is known to read it yet");
        run.says("--tpm-recipient");
        assert_eq!(fixture.head(), head, "the refusal committed");
        assert_eq!(fixture.declaration_text("alice"), declaration);
        assert!(
            !fixture.card_identity_file().exists(),
            "the refusal appended an identity"
        );
    }

    #[test]
    fn a_non_interactive_plugin_can_be_a_primary_recipient_and_an_interactive_one_cannot() {
        let fixture = Fixture::new();
        fixture.seed_declarations();
        let recipient = recipient_of(&generated(&["--generate", "--tpm-recipient"]));

        let undeclared = fixture.run(&["adduser", "carol", &recipient, "--yes"]);
        let undeclared = undeclared.expect_refusal("an undeclared plugin's recipient");
        undeclared.says("which the declarations do");
        undeclared.says("[age_plugins.tpm]");

        fixture.set_age_plugins(&json!({ "tpm": { "interactive": true, "generate": null } }));
        let interactive = fixture.run(&["adduser", "carol", &recipient, "--yes"]);
        let interactive =
            interactive.expect_refusal("an interactive plugin as a primary recipient");
        interactive.says("cannot be the");

        declare_tpm(&fixture);
        fixture
            .run(&["adduser", "carol", &recipient, "--yes"])
            .expect_success("a non-interactive plugin as a primary recipient");
        assert!(fixture.declaration_text("carol").contains(&recipient));
    }
}

// ── a FIDO2 key, through a plugin with no device ───────────────────────────

fn declare_fido2(fixture: &Fixture) {
    fixture.set_age_plugins(&json!({
        "fido2-hmac": { "interactive": true, "generate": ["-g"] }
    }));
}

/// What the stub prints for `-g`, with or without an identity line.
fn fido2_generated(path: &str, identity: bool) -> String {
    let mut command = harness::confined("age-plugin-fido2-hmac");
    command.arg("-g").env("PATH", path);
    if !identity {
        command.env("SAFIX_PLUGIN_STUB_NO_IDENTITY", "1");
    }
    let output = command.output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

fn fido2_recipient(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn toml_plugin_enrollment_edits_the_file_declaring_the_person_and_proves_the_key() {
    let fixture = Fixture::new();
    let people = format!(
        "[project]\nname = 'people'\nrevision = '1.0'\n[users.alice]\nrecipient = '{}' # primary\n",
        fixture.alice
    );
    let root = "enroll_hook = 'git show HEAD:people.toml | grep -q \"$2\" && echo ran-after-commit'\n\
        [project]\nname = 'demo'\nrevision = '1.0'\nextends = ['people.toml']\n\
        [age_plugins.fido2-hmac]\ngenerate = ['-g']\n\
        [profiles.default]\nTOKEN = { held_by = 'alice' }\n";
    std::fs::write(fixture.repo.join("people.toml"), &people).unwrap();
    std::fs::write(fixture.repo.join("safix.toml"), root).unwrap();
    fixture.git(&["add", "safix.toml", "people.toml"]);
    fixture.git(&["commit", "-qm", "declare alice and the plugin"]);
    let no_nix = ("SAFIX_NIX", "/nonexistent/safix-test/nix");
    fixture
        .run_env(
            &["set", "alice", "token"],
            Some("before-the-key"),
            &[no_nix],
        )
        .expect_success("write under the primary recipient");
    let path = path_with_stub(&fixture, "fido2-hmac");
    let run = enroll(
        &fixture,
        &[
            "enroll",
            "alice",
            "--plugin",
            "fido2-hmac",
            "--anchor",
            "desk-key",
        ],
        &[("PATH", &path), no_nix],
    );
    run.expect_success("enroll through the plugin")
        .says("The proof passed")
        .says("ran-after-commit");
    let edited = fixture.git(&["show", "HEAD:people.toml"]);
    assert!(edited.starts_with(&people));
    assert!(edited.contains("[users.alice.recovery_recipients.desk-key]"));
    assert!(
        fixture
            .git(&["show", "HEAD:.sops.yaml"])
            .contains("age1fido2-hmac1")
    );
    assert_eq!(
        std::fs::read_to_string(fixture.repo.join("safix.toml")).unwrap(),
        root
    );
}

#[test]
fn toml_card_enrollment_declares_secret_custody_before_wiring_the_recipient() {
    let fixture = Fixture::new();
    let text = format!(
        "[project]\nname = 'demo'\nrevision = '1.0'\n[users.alice]\nrecipient = '{}' # primary\n",
        fixture.alice
    );
    std::fs::write(fixture.repo.join("safix.toml"), &text).unwrap();
    fixture.git(&["add", "safix.toml"]);
    fixture.git(&["commit", "-qm", "declare alice"]);
    let path = path_with_stub(&fixture, "yubikey");
    let output = harness::confined("age-plugin-yubikey")
        .env("PATH", &path)
        .arg("-g")
        .output()
        .unwrap();
    assert!(output.status.success());
    let recipient = fido2_recipient(&String::from_utf8(output.stdout).unwrap());
    let card = fixture.card_env();
    let mut env: Vec<_> = card
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    env.extend([
        ("SAFIX_NIX", "/nonexistent/safix-test/nix"),
        ("SAFIX_CARD_STUB_SERIALS", "12345678"),
        ("SAFIX_CARD_STUB_RECIPIENT", &recipient),
        ("PATH", &path),
    ]);
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &env);
    // The card simulator and the wrapping plugin have independent identities.
    run.expect_refusal("the simulated card cannot prove possession")
        .says("INCOMPLETE");
    let edited = fixture.git(&["show", "HEAD:safix.toml"]);
    assert!(edited.starts_with(&text));
    assert!(edited.contains("[profiles.default.card-12345678-piv-access]"));
    assert!(edited.contains("[users.alice.recovery_recipients.yubikey-12345678]"));
    assert!(
        fixture
            .git(&["show", "HEAD:.sops.yaml"])
            .contains(&recipient)
    );
    assert!(fixture.card_identity().contains(&recipient));
}

#[test]
fn a_fido2_identity_file_enrolls_and_opens_the_file_through_the_plugin_protocol() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture
        .set("alice", "mail-password", "held-before-the-key")
        .expect_success("giving alice something to hold");
    declare_fido2(&fixture);
    let path = path_with_stub(&fixture, "fido2-hmac");
    let text = fido2_generated(&path, true);
    let recipient = fido2_recipient(&text);
    let identity = fixture.work.join("fido2.txt");
    std::fs::write(&identity, &text).unwrap();
    widen_alice(&mut fixture, &recipient);
    let keyfile = fixture.card_identity_file().to_string_lossy().into_owned();

    let run = enroll(
        &fixture,
        &[
            "enroll",
            "alice",
            "--plugin",
            "fido2-hmac",
            "--identity",
            &identity.to_string_lossy(),
            "--anchor",
            "desk-key",
        ],
        &[("PATH", &path), ("SAFIX_AGE_KEY_FILE", &keyfile)],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    run.says("The proof passed");
    let declaration = fixture.declaration_text("alice");
    assert!(declaration.contains("desk-key") && declaration.contains(&recipient));
    let line = text
        .lines()
        .find(|line| line.starts_with("AGE-PLUGIN-FIDO2-HMAC-1"))
        .unwrap();
    assert!(
        std::fs::read_to_string(fixture.card_identity_file())
            .unwrap()
            .lines()
            .any(|appended| appended == line)
    );

    // A second key of the same plugin does not open what the first was given.
    let other = fido2_generated(&path, true);
    let other_only = fixture.work.join("other-only.txt");
    std::fs::write(&other_only, &other).unwrap();
    assert!(!opens_with(&fixture, &other_only, &[("PATH", &path)]));
}

#[test]
fn a_fido2_key_with_no_identity_file_enrolls_its_default_identity() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture
        .set("alice", "mail-password", "held-before-the-key")
        .expect_success("giving alice something to hold");
    declare_fido2(&fixture);
    let path = path_with_stub(&fixture, "fido2-hmac");
    let recipient = fido2_recipient(&fido2_generated(&path, false));
    widen_alice(&mut fixture, &recipient);
    let keyfile = fixture.card_identity_file().to_string_lossy().into_owned();

    let run = enroll(
        &fixture,
        &[
            "enroll",
            "alice",
            "--plugin",
            "fido2-hmac",
            "--recipient",
            &recipient,
        ],
        &[("PATH", &path), ("SAFIX_AGE_KEY_FILE", &keyfile)],
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    run.says("The proof passed");
    let appended = std::fs::read_to_string(fixture.card_identity_file()).unwrap();
    // The bech32 encoding of the plugin's name and no data: `age -j fido2-hmac`.
    assert!(
        appended
            .lines()
            .any(|line| line.starts_with("AGE-PLUGIN-FIDO2-HMAC-1") && line.len() == 29),
        "{appended}"
    );
}

#[test]
fn the_card_and_an_undeclared_plugin_are_refused_by_enroll_plugin() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let head = fixture.head();
    let card = enroll(&fixture, &["enroll", "alice", "--plugin", "yubikey"], &[]);
    assert_eq!(card.code, Some(1));
    card.says("Run safix enroll without --plugin");
    let undeclared = enroll(
        &fixture,
        &["enroll", "alice", "--plugin", "fido2-hmac"],
        &[],
    );
    assert_eq!(undeclared.code, Some(1));
    undeclared.says("[age_plugins.fido2-hmac]");
    fixture.set_age_plugins(&json!({ "fido2-hmac": { "interactive": true, "generate": null } }));
    let nothing = enroll(
        &fixture,
        &["enroll", "alice", "--plugin", "fido2-hmac"],
        &[],
    );
    assert_eq!(nothing.code, Some(1));
    nothing.says("has no generator, and no identity was given");
    assert_eq!(fixture.head(), head);
}

// ── tagged recipients, under each age ──────────────────────────────────────

#[test]
fn a_raw_age_file_is_written_to_a_tagged_recipient_only_by_an_age_that_does_not_link_it() {
    // The tag is a classic recipient, which a raw age file cannot mix with a
    // hybrid one, so what the age release decides is reached only by a classic
    // alice.
    let mut fixture = Fixture::with_classic_identities();
    fixture.seed_declarations();
    let file = fixture.place_raw_age("alice", "deploy-token");
    let alice = fixture.alice.clone();
    fixture.set_raw_age_audience(&file, &["alice"], &[&alice, TAGTEST]);

    let run = fixture.set("alice", "deploy-token", "tagged-canary-7");
    if age_version() < (1, 4) {
        let run = run.expect_refusal("a tagged recipient under an age that links it");
        run.says("p256tag stanza");
        run.says("SAFIX_AGE");
        assert!(
            !fixture.repo.join(&file).exists(),
            "the refused write left a file"
        );
        return;
    }
    run.expect_success("a tagged recipient under age 1.4.0");
    let written = std::fs::read(fixture.repo.join(&file)).unwrap();
    let header = String::from_utf8_lossy(&written);
    assert!(header.contains("-> p256tagv2"), "{header}");
    assert!(!header.contains("-> p256tag "), "{header}");
    let opened = harness::confined("age")
        .args(["-d", "-j", "tagtest"])
        .arg(fixture.repo.join(&file))
        .output()
        .unwrap();
    assert!(opened.status.success());
    assert_eq!(opened.stdout, b"tagged-canary-7");
}

#[test]
fn a_sops_file_is_rewrapped_to_a_tagged_recipient_only_by_a_sops_that_parses_it() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture
        .set("alice", "mail-password", "held-before-the-tag")
        .expect_success("giving alice something to hold");
    widen_alice(&mut fixture, TAGTEST);
    let before = fixture.read(ALICE_FILE);

    let refused = fixture.run(&["fix", "--yes"]);
    let refused = refused.expect_refusal("a tagged recipient under sops 3.13.3");
    refused.says("needs a sops release after 3.13.3");
    assert_eq!(
        fixture.read(ALICE_FILE),
        before,
        "the refused fix moved the file"
    );

    // A sops reporting a later release lifts the refusal by itself; the stand-in
    // answers the version and hands every other invocation to the real one.
    let real = on_path("sops");
    let spool = fixture.work.join("sops-versions");
    let stand_in = fixture.work.join("later-sops");
    std::fs::write(
        &stand_in,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo asked >> '{}'; echo 'sops 3.14.0'; exit 0; fi\nexec '{}' \"$@\"\n",
            spool.display(),
            real.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    let lifted = fixture.run_env(
        &["fix", "--yes"],
        None,
        &[("SAFIX_SOPS", &stand_in.to_string_lossy())],
    );
    assert!(
        std::fs::read_to_string(&spool).unwrap().contains("asked"),
        "the version was not asked of SAFIX_SOPS"
    );
    lifted.silent_about("needs a sops release after 3.13.3");
}

// ── RSA host keys ──────────────────────────────────────────────────────────

/// A real RSA key pair of `bits`, and its public line.
fn rsa_key(fixture: &Fixture, name: &str, bits: u32) -> (PathBuf, String) {
    let private = fixture.work.join(name);
    let made = harness::confined("ssh-keygen")
        .args([
            "-q",
            "-t",
            "rsa",
            "-b",
            &bits.to_string(),
            "-N",
            "",
            "-C",
            "",
        ])
        .arg("-f")
        .arg(&private)
        .output()
        .unwrap();
    assert!(made.status.success());
    let public = std::fs::read_to_string(private.with_extension("pub"))
        .unwrap()
        .trim()
        .to_owned();
    (private, public)
}

#[test]
fn an_rsa_host_key_is_uploaded_to_its_own_paths_and_a_different_one_is_refused() {
    let mut fixture = Fixture::new();
    let (private, public) = rsa_key(&fixture, "deck-rsa", 3072);
    fixture.declare_machine("deck", Some(&public));
    let mut environment = fixture.transport_env();
    environment.push((
        "SAFIX_SSH_KEYGEN".to_owned(),
        on_path("ssh-keygen").display().to_string(),
    ));
    let pairs: Vec<(&str, &str)> = environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();

    let (other, _) = rsa_key(&fixture, "other-rsa", 3072);
    let refused_out = fixture.work.join("refused");
    fixture
        .run_env(
            &[
                "upload",
                "deck",
                "--directory",
                &refused_out.to_string_lossy(),
                "--identity",
                &other.to_string_lossy(),
            ],
            None,
            &pairs,
        )
        .expect_refusal("an RSA identity that is not the declared one");
    assert!(!refused_out.exists());

    let out = fixture.work.join("preseed");
    fixture
        .run_env(
            &[
                "upload",
                "deck",
                "--directory",
                &out.to_string_lossy(),
                "--identity",
                &private.to_string_lossy(),
            ],
            None,
            &pairs,
        )
        .expect_success("an RSA host key upload");
    let key = out.join("etc/ssh/ssh_host_rsa_key");
    assert_eq!(
        std::fs::read(&key).unwrap(),
        std::fs::read(&private).unwrap()
    );
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        std::fs::read_to_string(out.join("etc/ssh/ssh_host_rsa_key.pub"))
            .unwrap()
            .starts_with(&public)
    );
    assert!(!out.join("etc/ssh/ssh_host_ed25519_key").exists());
}

#[test]
fn an_rsa_recipient_under_2048_bits_is_refused_by_its_size() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let head = fixture.head();
    let (_, small) = rsa_key(&fixture, "small-rsa", 1024);
    let refused = fixture.run(&["adduser", "carol", &small, "--yes"]);
    let refused = refused.expect_refusal("a 1024-bit RSA recipient");
    refused.says("1024-bit RSA key");
    assert_eq!(fixture.head(), head);
}
