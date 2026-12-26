//! Which identity a run offers to the sops or age it starts, in which order,
//! and how a passphrase-encrypted identity file is unlocked.
//!
//! Driven over the real sops and age. The one stand-in is an age plugin, a
//! shell script on `PATH` named as age names a plugin binary, which records
//! that age ran it and then fails; whether age runs it at all is the claim, so
//! nothing it would answer matters. That it is the plugin age runs for the
//! identity, and not a script nobody reaches, is shown by the order that offers
//! the plugin kind alone, under which the record appears.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use harness::{ALICE_FILE, Fixture, Pick, SHARED_FILE};

/// A well-formed plugin identity for a plugin named `fixture`: the
/// `AGE-PLUGIN-FIXTURE-` prefix and a bech32 body over 32 bytes, which age
/// parses and hands to `age-plugin-fixture`.
const PLUGIN_IDENTITY: &str =
    "AGE-PLUGIN-FIXTURE-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SP4WEYH";

/// The value `make_sops_file` writes for `api-token`.
const API_TOKEN: &[u8] = b"fixture-value-for-api-token";

/// alice's identity file, the one every run is pointed at.
fn key_file(fixture: &Fixture) -> PathBuf {
    fixture.work.join("age-key.txt")
}

/// An `age-plugin-fixture` that records each invocation's arguments and fails,
/// and the `PATH` that finds it first.
fn recording_plugin(fixture: &Fixture) -> (PathBuf, String) {
    let directory = fixture.scratch_dir("plugin-bin");
    let record = fixture.scratch_dir("plugin-record").join("invocations");
    let plugin = directory.join("age-plugin-fixture");
    std::fs::write(
        &plugin,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 1\n",
            record.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        directory.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (record, path)
}

/// Put the plugin identity ahead of the software identity in alice's file, so
/// a run that offered both kinds at once would reach the plugin first.
fn prepend_plugin_identity(fixture: &Fixture) {
    let software = std::fs::read_to_string(key_file(fixture)).unwrap();
    std::fs::write(key_file(fixture), format!("{PLUGIN_IDENTITY}\n{software}")).unwrap();
}

/// A file identity that opens the file ends the search before a plugin, such
/// as a hardware key's, is offered; an order naming the plugin kind alone
/// offers it alone.
///
/// Drill: offering every kind to one sops child, as 0.6.1 did, runs the plugin
/// on the default order and turns the first assertion red.
#[test]
fn a_file_identity_opens_a_file_before_a_plugin_is_offered() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    prepend_plugin_identity(&fixture);
    let (record, path) = recording_plugin(&fixture);

    let read = fixture
        .run_env(&["get", "alice", "api-token"], None, &[("PATH", &path)])
        .expect_success("get with a file identity and a plugin identity");
    assert_eq!(read.stdout, API_TOKEN);
    assert!(
        !record.exists(),
        "the plugin ran although the file identity opens the file:\n{}",
        std::fs::read_to_string(&record).unwrap_or_default()
    );

    let refused = fixture.run_env(
        &["get", "alice", "api-token"],
        None,
        &[("PATH", &path), ("SAFIX_IDENTITY_ORDER", "plugin")],
    );
    assert!(!refused.succeeded(), "the plugin alone read the value");
    assert!(refused.stdout.is_empty(), "a refused read wrote to stdout");
    let invocations = std::fs::read_to_string(&record).unwrap_or_default();
    assert!(
        invocations.contains("--age-plugin=identity-v1"),
        "the plugin kind alone did not reach the plugin:\n{invocations}"
    );
}

/// alice, bob and carol on one shared file, committed, then carol out of its
/// audience, so `fix` both re-wraps the file and draws it a new data key; with
/// the plugin identity ahead of alice's software identity in her file.
fn carol_leaves_a_file_alice_holds_a_plugin_for() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    let (carol, _identity) = fixture.new_identity("carol");
    fixture.declare_person("carol", &carol);
    let alice = fixture.alice.clone();
    let bob = fixture.bob.clone();
    fixture.set_audience(
        SHARED_FILE,
        &["alice", "bob", "carol"],
        &[&alice, &bob, &carol],
    );
    fixture.encrypt_to(SHARED_FILE, &[&alice, &bob, &carol], "wifi-psk: kept\n");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "fixture: a file carol can open"]);
    fixture.set_audience(SHARED_FILE, &["alice", "bob"], &[&alice, &bob]);
    fixture.write_policy_agreeing(&["alice", "bob"]);
    fixture.git(&["add", "-A"]);
    fixture.git(&[
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "fixture: carol leaves the audience",
    ]);
    prepend_plugin_identity(&fixture);
    fixture
}

/// `fix` follows the same order for its re-wrap and for the new data key that
/// follows a narrowing, one file at a time and fanned out: the file identity
/// opens the file and the plugin is never run. An order naming the plugin kind
/// alone reaches the plugin and refuses, naming what it offered.
///
/// Drill: building `updatekeys` or `rotate` offered every kind at once, as the
/// combined offer did, runs the plugin and turns the first assertion red.
#[test]
fn fix_rewraps_a_file_with_a_file_identity_before_a_plugin_is_offered() {
    for concurrency in ["1", "4"] {
        let fixture = carol_leaves_a_file_alice_holds_a_plugin_for();
        let (record, path) = recording_plugin(&fixture);
        let before = fixture.ciphertext_lines(SHARED_FILE);
        let fixed = fixture
            .run_env(
                &["fix", "--yes"],
                None,
                &[("PATH", &path), ("SAFIX_FIX_CONCURRENCY", concurrency)],
            )
            .expect_success("fix with a file identity and a plugin identity");
        assert!(
            !record.exists(),
            "concurrency {concurrency}: the plugin ran although the file identity opens the file:\n{}",
            std::fs::read_to_string(&record).unwrap_or_default()
        );
        fixed.says("==> sops rotate");
        assert_ne!(
            fixture.ciphertext_lines(SHARED_FILE),
            before,
            "concurrency {concurrency}: no value moved to a new data key"
        );

        let fixture = carol_leaves_a_file_alice_holds_a_plugin_for();
        let (record, path) = recording_plugin(&fixture);
        let refused = fixture.run_env(
            &["fix", "--yes"],
            None,
            &[
                ("PATH", &path),
                ("SAFIX_FIX_CONCURRENCY", concurrency),
                ("SAFIX_IDENTITY_ORDER", "plugin"),
            ],
        );
        assert_eq!(
            refused.code,
            Some(128),
            "concurrency {concurrency}: {}",
            refused.combined()
        );
        refused.says("no identity safix offered opens");
        let invocations = std::fs::read_to_string(&record).unwrap_or_default();
        assert!(
            invocations.contains("--age-plugin=identity-v1"),
            "concurrency {concurrency}: the plugin kind alone did not reach the plugin:\n{invocations}"
        );
    }
}

/// The same order holds for a raw age file, which `age` opens rather than sops.
#[test]
fn a_raw_age_file_is_opened_by_the_file_identity_before_a_plugin_is_offered() {
    let mut fixture = Fixture::new();
    let alice = fixture.alice.clone();
    fixture.declare_person("alice", &alice);
    fixture.seed_holder_of_nothing("alice");
    let file = fixture.place_raw_age("alice", "deploy-key");
    fixture.set_audience(&file, &["alice"], &[&alice]);
    commit(&fixture, &file, &encrypted(&[&alice]));
    prepend_plugin_identity(&fixture);
    let (record, path) = recording_plugin(&fixture);

    let read = fixture
        .run_env(&["get", "alice", "deploy-key"], None, &[("PATH", &path)])
        .expect_success("get of a raw age file with both kinds held");
    assert_eq!(read.stdout, RAW_VALUE);
    assert!(
        !record.exists(),
        "the plugin ran although the file identity opens the raw age file"
    );
}

/// An order that is not a list of kinds is refused before anything is
/// decrypted, naming what is wrong with it.
#[test]
fn an_identity_order_that_is_not_a_list_of_kinds_is_refused() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    for (value, reason) in [
        ("file,file", "'file' is named twice"),
        ("file,card", "'card' is not a kind"),
        ("file,,ssh", "it names an empty kind"),
    ] {
        let refused = fixture.run_graphical_env(
            &["get", "alice", "api-token"],
            &[("SAFIX_IDENTITY_ORDER", value)],
        );
        assert_eq!(refused.code, Some(1), "{value}: {}", refused.combined());
        assert_eq!(refused.refusal_code(), "identity_order_invalid", "{value}");
        refused.says(reason);
        assert!(refused.stdout.is_empty(), "{value}: a refused read wrote");
    }
}

/// The value every raw age file here holds.
const RAW_VALUE: &[u8] = b"CANARY-raw-age-value";

/// What `age` writes for [`RAW_VALUE`] to these recipients.
fn encrypted(recipients: &[&str]) -> Vec<u8> {
    let mut age = harness::confined("age");
    age.arg("--encrypt");
    for recipient in recipients {
        age.args(["-r", recipient]);
    }
    let mut child = age
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), RAW_VALUE).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "age refused to encrypt");
    output.stdout
}

/// Put these bytes at the raw age file and commit them.
fn commit(fixture: &Fixture, file: &str, bytes: &[u8]) {
    let path = fixture.repo.join(file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-qm", "fixture: raw age ciphertext"]);
}

/// An Ed25519 key at `path`, with no passphrase, and its public line.
fn ssh_key_at(path: &Path) -> String {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::set_permissions(
        path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let minted = harness::confined("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(minted.success(), "could not mint an SSH key");
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    std::fs::read_to_string(public).unwrap().trim().to_owned()
}

/// One rule decides which SSH keys are offered, for a SOPS file and a raw age
/// file alike: `~/.ssh/id_ed25519` by default, none when
/// `SAFIX_AGE_SSH_KEY_PATHS` is set and empty, and exactly the keys it names
/// when it names some.
///
/// Drill: 0.6.1 let sops find `~/.ssh` by itself and gave age only the named
/// keys, so the raw age read on the default turned red there, and the SOPS
/// read with the empty list still succeeded.
#[test]
fn one_ssh_rule_opens_sops_and_raw_age_files_alike() {
    let mut fixture = Fixture::new();
    let default_key = fixture.work.join(".ssh/id_ed25519");
    let ssh = ssh_key_at(&default_key);

    fixture.encrypt_to(ALICE_FILE, &[&ssh], "api-token: \"ssh-sops-value\"\n");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-qm", "fixture: a sops file for the SSH key"]);
    let file = fixture.place_raw_age("alice", "deploy-key");
    fixture.set_audience(&file, &["alice"], &[&ssh]);
    commit(&fixture, &file, &encrypted(&[&ssh]));

    let reads = |extra: &[(&str, &str)]| {
        [
            fixture.run_env(&["get", "alice", "api-token"], None, extra),
            fixture.run_env(&["get", "alice", "deploy-key"], None, extra),
        ]
    };

    let [sops, raw] = reads(&[]);
    assert_eq!(
        sops.expect_success("the SOPS file on the default SSH key")
            .stdout,
        b"ssh-sops-value"
    );
    assert_eq!(
        raw.expect_success("the raw age file on the default SSH key")
            .stdout,
        RAW_VALUE
    );

    for run in reads(&[("SAFIX_AGE_SSH_KEY_PATHS", "")]) {
        assert!(
            !run.succeeded(),
            "an empty SAFIX_AGE_SSH_KEY_PATHS still offered ~/.ssh:\n{}",
            run.combined()
        );
        assert!(run.stdout.is_empty(), "a refused read wrote to stdout");
    }

    let elsewhere = fixture.scratch_dir("named-keys").join("id_ed25519");
    std::fs::rename(&default_key, &elsewhere).unwrap();
    let named = elsewhere.to_str().unwrap();
    let [sops, raw] = reads(&[("SAFIX_AGE_SSH_KEY_PATHS", named)]);
    assert_eq!(
        sops.expect_success("the SOPS file on a named SSH key")
            .stdout,
        b"ssh-sops-value"
    );
    assert_eq!(
        raw.expect_success("the raw age file on a named SSH key")
            .stdout,
        RAW_VALUE
    );
}

/// A read no identity opens says where each kind was looked for and what to
/// set, for a SOPS file and a raw age file, whether something was offered or
/// nothing was found.
#[test]
fn a_read_no_identity_opens_names_where_safix_looked() {
    let mut fixture = Fixture::new();
    let stranger = fixture.new_identity("stranger").1.display().to_string();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    let alice = fixture.alice.clone();
    let file = fixture.place_raw_age("alice", "deploy-key");
    fixture.set_audience(&file, &["alice"], &[&alice]);
    commit(&fixture, &file, &encrypted(&[&alice]));
    let home = fixture.work.display().to_string();
    let default = ssh_key_at(&fixture.work.join(".ssh/id_ed25519"));
    assert!(default.starts_with("ssh-ed25519 "));

    for entry in ["api-token", "deploy-key"] {
        let offered = fixture
            .run_env(
                &["get", "alice", entry],
                None,
                &[
                    ("SOPS_AGE_KEY_FILE", stranger.as_str()),
                    ("SAFIX_AGE_SSH_KEY_PATHS", ""),
                ],
            )
            .expect_refusal("a read with another person's identity");
        assert!(offered.stdout.is_empty(), "{entry}: a refused read wrote");
        offered.says("no identity safix offered opens");
        offered.says(&format!("file: {stranger}, which SOPS_AGE_KEY_FILE names"));
        offered.says("in the order file,plugin,ssh,pgp");
        offered.says(&format!(
            "not {home}/.ssh/id_ed25519, because SAFIX_AGE_SSH_KEY_PATHS replaces the default keys"
        ));

        let nothing = fixture
            .run_env(
                &["get", "alice", entry],
                None,
                &[("SOPS_AGE_KEY_FILE", ""), ("SAFIX_AGE_SSH_KEY_PATHS", "")],
            )
            .expect_refusal("a read with no identity at all");
        nothing.says("no identity was found to open");
        nothing.says(&format!("there is no {home}/.config/sops/age/keys.txt"));
        nothing.says("SAFIX_AGE_KEY_FILE");
        nothing.says("SAFIX_GNUPGHOME");
    }
}

/// How long a run that unlocks the identity file is given before it is ended:
/// age's passphrase decryption is an scrypt of work factor 18, about a second
/// on an idle machine and many times that on a loaded one, which the picker's
/// own deadline for keystrokes alone does not allow for.
const PASSPHRASE_DEADLINE: &str = "180";

/// The passphrase the identity file below is encrypted with.
const PASSPHRASE: &str = "fixture identity passphrase";

/// Replace alice's identity file with itself encrypted under [`PASSPHRASE`],
/// as `age -p` writes one, and remove the plain copy.
fn encrypt_identity_file(fixture: &Fixture) {
    let encrypted = fixture.scratch("age-key.txt.age");
    let status = harness::confined("age")
        .args(["--encrypt", "-j", "batchpass", "-o"])
        .arg(&encrypted)
        .arg(key_file(fixture))
        .env("AGE_PASSPHRASE", PASSPHRASE)
        .status()
        .unwrap();
    assert!(status.success(), "age could not encrypt the identity file");
    std::fs::rename(&encrypted, key_file(fixture)).unwrap();
    std::fs::set_permissions(key_file(fixture), std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Every file under `directory` holding `needle`.
fn files_holding(directory: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            found.extend(files_holding(&path, needle));
        } else if kind.is_file()
            && std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        {
            found.push(path);
        }
    }
    found
}

/// A passphrase-encrypted identity file opens a SOPS file at a terminal: the
/// passphrase is asked for once on the terminal, not echoed, and neither it nor
/// the identity it unlocks is left in a file.
#[test]
fn a_passphrase_encrypted_identity_file_opens_a_file_at_a_terminal() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    encrypt_identity_file(&fixture);
    assert!(
        files_holding(&fixture.work, b"AGE-SECRET-KEY-").is_empty(),
        "a plain identity was left behind by the fixture itself"
    );

    let picked = fixture.pick(&Pick {
        arguments: &["get", "alice", "api-token"],
        keystrokes: &[&[&format!("{PASSPHRASE}\n")]],
        drawn_before: &[Some("passphrase: ")],
        deadline: Some(PASSPHRASE_DEADLINE),
        ..Pick::default()
    });
    assert_eq!(
        picked.run.code,
        Some(0),
        "{}\n{}",
        picked.run.stderr,
        picked.drawn
    );
    assert_eq!(picked.run.stdout, API_TOKEN);
    assert_eq!(
        picked.drawn.matches("passphrase: ").count(),
        1,
        "the passphrase was not asked for exactly once:\n{}",
        picked.drawn
    );
    assert!(
        !picked.drawn.contains(PASSPHRASE),
        "the passphrase was echoed"
    );
    assert!(
        picked.restored,
        "the terminal's attributes were not restored"
    );
    for needle in [PASSPHRASE.as_bytes(), b"AGE-SECRET-KEY-"] {
        let left = files_holding(&fixture.work, needle);
        assert!(left.is_empty(), "left behind in {left:?}");
    }
}

/// A wrong passphrase is refused naming the file, and nothing is decrypted.
#[test]
fn a_wrong_passphrase_is_refused_and_decrypts_nothing() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    encrypt_identity_file(&fixture);

    let picked = fixture.pick(&Pick {
        arguments: &["get", "alice", "api-token"],
        keystrokes: &[&["not the passphrase\n"]],
        drawn_before: &[Some("passphrase: ")],
        deadline: Some(PASSPHRASE_DEADLINE),
        graphical: true,
        ..Pick::default()
    });
    assert_eq!(picked.run.code, Some(1), "{}", picked.run.stderr);
    assert!(
        picked.run.stdout.is_empty(),
        "a refused read wrote to stdout"
    );
    assert_eq!(picked.run.refusal_code(), "identity_passphrase_rejected");
    assert!(
        picked
            .run
            .stderr
            .contains(&key_file(&fixture).display().to_string()),
        "the refusal does not name the file:\n{}",
        picked.run.stderr
    );
}

/// With no terminal to ask on, a passphrase-encrypted identity file is a clean
/// refusal rather than a hang or a read from standard input.
#[test]
fn a_passphrase_encrypted_identity_file_without_a_terminal_is_refused() {
    let fixture = Fixture::new();
    fixture.make_sops_file(ALICE_FILE, &["api-token"]);
    encrypt_identity_file(&fixture);

    let refused = fixture.run_env(
        &["get", "alice", "api-token"],
        Some(&format!("{PASSPHRASE}\n")),
        &[],
    );
    assert_eq!(refused.code, Some(1), "{}", refused.combined());
    assert!(refused.stdout.is_empty(), "a refused read wrote to stdout");
    refused.says("there is no terminal to ask for it on");
}

/// `keygen` refuses to append to a passphrase-encrypted identity file, before
/// it mints anything, and leaves the file as it was.
#[test]
fn keygen_refuses_a_passphrase_encrypted_identity_file() {
    let fixture = Fixture::new();
    encrypt_identity_file(&fixture);
    let directory = fixture.scratch_dir("encrypted-identities");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = directory.join("keys.txt");
    std::fs::copy(key_file(&fixture), &file).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = std::fs::read(&file).unwrap();

    let refused = fixture.run_graphical_env(
        &["keygen", "--kind", "age"],
        &[("SAFIX_AGE_KEY_FILE", file.to_str().unwrap())],
    );
    assert_eq!(refused.code, Some(1), "{}", refused.combined());
    assert_eq!(refused.refusal_code(), "identity_file_encrypted");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "the encrypted identity file changed"
    );
    refused.silent_about("AGE-SECRET-KEY");
}

/// A raw age audience holding a hybrid person beside a classic recipient, as
/// adding a hybrid person to a file a machine holds makes one, is refused by
/// `fix` before it writes anything, naming both remedies.
///
/// Drill: without the check before the policy write, `fix` rewrote
/// `.sops.yaml` and then failed inside age's own refusal.
#[test]
fn fix_refuses_a_raw_age_audience_mixing_hybrid_and_classic_before_writing() {
    let mut fixture = Fixture::new();
    fixture.seed_holder_of_nothing("alice");
    let file = fixture.place_raw_age("alice", "deploy-key");
    let hybrid_key = fixture.scratch("hybrid-key.txt");
    let minted = harness::confined("age-keygen")
        .arg("-pq=true")
        .arg("-o")
        .arg(&hybrid_key)
        .status()
        .unwrap();
    assert!(minted.success(), "could not mint a hybrid identity");
    let hybrid = String::from_utf8(
        harness::confined("age-keygen")
            .arg("-y")
            .arg(&hybrid_key)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let machine = fixture.ssh_recipient();
    fixture.set_audience(&file, &["alice"], &[&hybrid, &machine]);
    commit(&fixture, &file, &encrypted(&[&machine]));
    let before = std::fs::read(fixture.repo.join(&file)).unwrap();
    let policy = fixture.read(".sops.yaml");
    let head = fixture.head();

    let refused = fixture.run_graphical_env(&["fix", "--yes"], &[]);
    assert_eq!(refused.code, Some(1), "{}", refused.combined());
    assert_eq!(refused.refusal_code(), "raw_age_recipients_mixed");
    // The graphical reporter wraps its prose to the terminal's width, which can
    // split a command across lines; the plain one prints it whole.
    let plain = fixture.run(&["fix", "--yes"]);
    assert_eq!(plain.code, Some(1), "{}", plain.combined());
    plain.says("safix keygen --kind age --classic");
    plain.says("SOPS format");
    assert_eq!(
        std::fs::read(fixture.repo.join(&file)).unwrap(),
        before,
        "the raw age file changed"
    );
    assert_eq!(
        fixture.read(".sops.yaml"),
        policy,
        "the policy was rewritten"
    );
    assert_eq!(fixture.head(), head, "a commit was made");
}
