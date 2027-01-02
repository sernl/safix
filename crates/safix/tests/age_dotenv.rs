//! `safix sync age-dotenv` and `safix audit age-dotenv` against real age files.
//!
//! Every file is encrypted by the age on the path to two recipients, the
//! fixture's alice and a colleague minted for the test, and what a run left is
//! decrypted with each identity alone.
//!
//! Every expectation is asserted against a literal written in this file.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::Stdio;

use harness::{ALICE_FILE, Fixture};
use serde_json::json;

/// Lines whose spelling a rewrite could lose: a comment, a blank line, an
/// `export`, a trailing comment, and a value other readers interpolate.
const TEXT: &str = "\
# deployment

export API_TOKEN=old-token # rotated monthly
DATABASE_URL=\"postgres://${USER}@db/app\"
PLAIN=kept
";

/// The declared file, and the identity of the colleague it is shared with.
struct Shared {
    path: PathBuf,
    recipient: String,
    colleague: PathBuf,
}

impl Shared {
    fn new(fixture: &Fixture, text: &str, armored: bool) -> Self {
        let (recipient, colleague) = fixture.new_identity("colleague");
        let path = fixture.scratch("team.env.age");
        encrypt(&path, text, &[&fixture.alice, &recipient], armored);
        Self {
            path,
            recipient,
            colleague,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).unwrap()
    }

    /// The text, as one identity alone decrypts it.
    fn read_as(&self, identity: &std::path::Path) -> String {
        let decrypted = harness::confined("age")
            .arg("--decrypt")
            .arg("-i")
            .arg(identity)
            .arg(&self.path)
            .output()
            .unwrap();
        assert!(
            decrypted.status.success(),
            "{} no longer opens the file: {}",
            identity.display(),
            String::from_utf8_lossy(&decrypted.stderr)
        );
        String::from_utf8(decrypted.stdout).unwrap()
    }
}

fn encrypt(path: &std::path::Path, text: &str, recipients: &[&str], armored: bool) {
    let mut command = harness::confined("age");
    command.arg("--encrypt");
    if armored {
        command.arg("--armor");
    }
    for recipient in recipients {
        command.arg("--recipient").arg(recipient);
    }
    let mut child = command
        .arg("--output")
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

fn declare(fixture: &mut Fixture, shared: &Shared, recipients: &[&str], mode: &str, key: &str) {
    fixture.seed_output("token", ALICE_FILE);
    fixture.seed_store_mapping(
        "age-dotenv",
        "team",
        mode,
        ("alice", "token"),
        &json!({ "file": "team", "key": key }),
        &json!({}),
    );
    fixture.store_settings_are(
        "age-dotenv",
        json!({ "files": { "team": {
            "path": shared.path,
            "allRecipientsAfterWrite": recipients,
        } } }),
    );
}

fn holds(fixture: &Fixture, value: &str) {
    fixture
        .run_with(&["set", "alice", "token"], value)
        .expect_success("seeding the safix side");
}

/// The identity safix decrypts with in this fixture.
fn alices_identity(fixture: &Fixture) -> PathBuf {
    let environment = fixture.command(&["check"]);
    environment
        .get_envs()
        .find(|(name, _)| *name == "SOPS_AGE_KEY_FILE")
        .and_then(|(_, value)| value)
        .map(PathBuf::from)
        .unwrap()
}

/// A write changes one value; every other byte stays, and both declared
/// recipients still open the file.
#[test]
fn a_push_changes_one_value_and_both_recipients_still_read_it() {
    for armored in [false, true] {
        let mut fixture = Fixture::new();
        let shared = Shared::new(&fixture, TEXT, armored);
        let alice = fixture.alice.clone();
        declare(
            &mut fixture,
            &shared,
            &[&alice, &shared.recipient],
            "safix-to-age-dotenv",
            "API_TOKEN",
        );
        holds(&fixture, "it's-new $x");
        fixture
            .run(&["sync", "age-dotenv"])
            .expect_refusal("a value holding both a quote and a dollar sign")
            .says("holds both");

        holds(&fixture, "new token");
        let before = shared.bytes();
        fixture
            .run(&["audit", "age-dotenv"])
            .expect_refusal("an audit of two values that differ")
            .says("diverged");
        assert_eq!(shared.bytes(), before, "an audit wrote");

        fixture
            .run(&["sync", "age-dotenv"])
            .expect_success("a push")
            .says("safix-to-age-dotenv  updated")
            .silent_about("new token");
        let expected = TEXT.replace("old-token", "'new token'");
        assert_eq!(shared.read_as(&alices_identity(&fixture)), expected);
        assert_eq!(shared.read_as(&shared.colleague), expected);
        assert_eq!(
            shared.bytes().starts_with(b"-----BEGIN"),
            armored,
            "the armor changed"
        );

        let after = shared.bytes();
        fixture
            .run(&["sync", "age-dotenv"])
            .expect_success("a second run")
            .says("unchanged");
        assert_eq!(shared.bytes(), after, "an unchanged run wrote");
    }
}

/// The value reaches age on standard input: no argument vector or environment
/// carries it.
#[test]
fn the_value_is_in_no_argument_vector_or_environment() {
    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, TEXT, false);
    let alice = fixture.alice.clone();
    declare(
        &mut fixture,
        &shared,
        &[&alice, &shared.recipient],
        "safix-to-age-dotenv",
        "API_TOKEN",
    );
    holds(&fixture, "watched-token");
    let recorder = fixture.scratch("age-recorder");
    let record = fixture.scratch("age-record");
    let real = harness::confined("sh")
        .args(["-c", "command -v age"])
        .output()
        .unwrap();
    std::fs::write(
        &recorder,
        format!(
            "#!/bin/sh\n{{ printf '%s\\n' \"$@\"; env; }} >> {}\nexec {} \"$@\"\n",
            record.display(),
            String::from_utf8(real.stdout).unwrap().trim()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&recorder, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    fixture
        .run_env(
            &["sync", "age-dotenv"],
            None,
            &[("SAFIX_AGE", recorder.to_str().unwrap())],
        )
        .expect_success("a push through the recorder");
    let seen = std::fs::read_to_string(&record).unwrap();
    assert!(seen.contains("--encrypt"), "no write was observed:\n{seen}");
    for plaintext in ["watched-token", "old-token"] {
        assert!(!seen.contains(plaintext), "{plaintext} left standard input");
    }
}

/// An absent key is appended, with the line before it closed.
#[test]
fn a_backup_appends_an_absent_key_and_never_overwrites_one() {
    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, "A=1\nB=2", false);
    let alice = fixture.alice.clone();
    declare(
        &mut fixture,
        &shared,
        &[&alice, &shared.recipient],
        "backup",
        "API_TOKEN",
    );
    holds(&fixture, "first");
    fixture
        .run(&["sync", "age-dotenv"])
        .expect_success("a backup into absence");
    assert_eq!(
        shared.read_as(&shared.colleague),
        "A=1\nB=2\nAPI_TOKEN=first\n"
    );

    holds(&fixture, "second");
    let before = shared.bytes();
    fixture
        .run(&["sync", "age-dotenv"])
        .expect_refusal("a backup over a different value")
        .says("conflict");
    assert_eq!(shared.bytes(), before);
}

/// A pull needs no recipient list and writes nothing; every writing mode is
/// refused without one before the file is read.
#[test]
fn without_a_recipient_list_only_a_pull_runs() {
    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, TEXT, false);
    declare(
        &mut fixture,
        &shared,
        &[],
        "age-dotenv-to-safix",
        "API_TOKEN",
    );
    let before = shared.bytes();
    fixture
        .run(&["sync", "age-dotenv"])
        .expect_success("a pull with no list")
        .says("pulled");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "old-token");
    assert_eq!(shared.bytes(), before, "a pull wrote the file");

    for mode in ["safix-to-age-dotenv", "two-way", "backup"] {
        let mut fixture = Fixture::new();
        let shared = Shared::new(&fixture, TEXT, false);
        declare(&mut fixture, &shared, &[], mode, "API_TOKEN");
        holds(&fixture, "new-token");
        let before = shared.bytes();
        fixture
            .run(&["sync", "age-dotenv"])
            .expect_refusal(mode)
            .says("allRecipientsAfterWrite does not say to whom");
        assert_eq!(shared.bytes(), before, "{mode} wrote");
    }
}

/// A list leaving out the identity safix reads with, or mixing recipients one
/// age file cannot hold, is refused with the file as it was.
#[test]
fn a_list_that_locks_safix_out_or_cannot_be_one_file_is_refused() {
    let hybrid = harness::confined("age-keygen")
        .arg("-pq=true")
        .output()
        .unwrap();
    assert!(hybrid.status.success());
    let hybrid = String::from_utf8(hybrid.stdout)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.split_once("public key: ")
                .map(|(_, key)| key.to_owned())
        })
        .unwrap();

    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, TEXT, false);
    let alice = fixture.alice.clone();
    // Both kinds are named, so the list is mixed whichever kind alice holds.
    let classic = fixture.new_classic_recipient();
    let before = shared.bytes();
    for (recipients, reason) in [
        (
            vec![shared.recipient.as_str()],
            "none of allRecipientsAfterWrite is an identity safix reads with",
        ),
        (
            vec![alice.as_str(), hybrid.as_str(), classic.as_str()],
            "both hybrid post-quantum (age1pq1…) and classic recipients",
        ),
    ] {
        fixture.forget_store("age-dotenv");
        declare(
            &mut fixture,
            &shared,
            &recipients,
            "safix-to-age-dotenv",
            "API_TOKEN",
        );
        holds(&fixture, "new-token");
        fixture
            .run(&["sync", "age-dotenv"])
            .expect_refusal(reason)
            .says(reason);
        assert_eq!(shared.bytes(), before, "a refused list wrote");
        let beside: Vec<_> = std::fs::read_dir(shared.path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("safix-tmp"))
            .collect();
        assert!(beside.is_empty(), "a candidate was left behind: {beside:?}");
    }
}

/// A two-way mapping remembers in a comment, and the next run follows the side
/// that moved.
#[test]
fn a_two_way_mapping_remembers_in_a_comment() {
    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, "A=1\n", false);
    let alice = fixture.alice.clone();
    let recipients = [alice.as_str(), shared.recipient.as_str()];
    declare(&mut fixture, &shared, &recipients, "two-way", "API_TOKEN");
    holds(&fixture, "agreed");
    fixture
        .run(&["sync", "age-dotenv"])
        .expect_success("the first two-way run");
    let text = shared.read_as(&shared.colleague);
    let remembered = text
        .strip_prefix(
            "A=1\nAPI_TOKEN=agreed\n# safix-sync-state API_TOKEN safix-sync-v2 m=19456,t=2,p=1 ",
        )
        .unwrap_or_else(|| panic!("the record is not one comment line:\n{text}"));
    assert!(
        !remembered.trim_end().contains('\n'),
        "the record is not one comment line:\n{text}"
    );

    encrypt(
        &shared.path,
        &text.replace("=agreed", "=moved"),
        &recipients,
        false,
    );
    fixture
        .run(&["sync", "age-dotenv"])
        .expect_success("a run after the colleague's change")
        .says("pulled");
    assert_eq!(fixture.value(ALICE_FILE, "token"), "moved");
    assert_eq!(
        shared
            .read_as(&shared.colleague)
            .matches("safix-sync-state")
            .count(),
        1,
        "a second record was added instead of replacing the first"
    );
}

/// A key assigned twice, a value readers disagree on, and a file encrypted with
/// a passphrase or to somebody else are refused.
#[test]
fn what_cannot_be_read_one_way_is_refused() {
    let mut fixture = Fixture::new();
    let shared = Shared::new(&fixture, "API_TOKEN=one\nAPI_TOKEN=two\n", false);
    let alice = fixture.alice.clone();
    let recipients = [alice.as_str(), shared.recipient.as_str()];
    declare(
        &mut fixture,
        &shared,
        &recipients,
        "safix-to-age-dotenv",
        "API_TOKEN",
    );
    holds(&fixture, "new-token");
    let refused = |fixture: &Fixture, what: &str, says: &str| {
        let before = shared.bytes();
        let run = fixture.run(&["sync", "age-dotenv"]).expect_refusal(what);
        run.says(says);
        run.silent_about("hidden");
        assert_eq!(shared.bytes(), before, "{what} was written over");
    };
    refused(
        &fixture,
        "a key assigned twice",
        "line 1 and again on line 2",
    );

    encrypt(
        &shared.path,
        "API_TOKEN=\"hidden$HOME\"\n",
        &recipients,
        false,
    );
    refused(
        &fixture,
        "an interpolated value",
        "disagree on interpolating",
    );

    encrypt(
        &shared.path,
        "API_TOKEN=hidden\n",
        &[&shared.recipient],
        false,
    );
    refused(
        &fixture,
        "a file this identity does not open",
        "age did not decrypt it",
    );

    // The header alone is what safix reads before refusing; age writes a
    // passphrase file only from a terminal.
    std::fs::write(
        &shared.path,
        "age-encryption.org/v1\n-> scrypt bBjlhJVYZeE4aqUdmtRHfw 18\n\
         ZV/AhotwSGqaPCU43cepl4WYUouAa17a3xpu4G2yi5k\n\
         --- fgMiVLJHMlg9fW7CVG/hPS5EAU4Zeg19LyCP7SoH5nA\n",
    )
    .unwrap();
    refused(
        &fixture,
        "a passphrase-encrypted file",
        "encrypted with a passphrase",
    );
}

#[path = "support/store_cases.rs"]
mod cases;

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    cases::modes("age-dotenv", |mode| {
        let mut f = Fixture::new();
        let shared = Shared::new(&f, "OTHER=unrelated\n", false);
        let alice = f.alice.clone();
        declare(&mut f, &shared, &[&alice], mode, "TOKEN");
        cases::Cases {
            fixture: &f,
            target: "age-dotenv",
            env: &[],
            feed: "",
            other: &|text| encrypt(&shared.path, &format!("TOKEN={text}\n"), &[&alice], false),
        }
        .at_address(
            mode,
            |moved| Fixture::relocate(&shared.path, moved),
            Some(&|| {
                encrypt(
                    &shared.path,
                    "TOKEN=first\nTOKEN=second\n",
                    &[&alice],
                    false,
                );
            }),
        );
    });
}
