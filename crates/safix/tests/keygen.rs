//! `keygen --kind age [--hybrid|--classic]`, over the real `age-keygen` and over
//! stand-ins for one that cannot honour the kind asked for.
//!
//! What is asserted is what an operator cannot check by reading the output: that
//! the identity file still holds the first identity byte for byte, that exactly
//! one hybrid identity followed it, that the recipient printed is the one that
//! identity derives, that no private line reached either stream, and that the
//! kind minted is the kind asked for whichever age is on `PATH`, or nothing is
//! appended.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use harness::{Fixture, Run};

/// An identity file in a mode-700 directory of its own, not yet written.
fn identity_file(fixture: &Fixture) -> PathBuf {
    let directory = fixture.scratch_dir("keygen-identities");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    directory.join("keys.txt")
}

fn keygen(fixture: &Fixture, file: &Path, arguments: &[&str]) -> Run {
    let mut full = vec!["keygen"];
    full.extend_from_slice(arguments);
    fixture.run_env(
        &full,
        None,
        &[("SAFIX_AGE_KEY_FILE", file.to_str().unwrap())],
    )
}

/// What `age-keygen -y` derives from one private line.
fn recipient_of_line(line: &str) -> String {
    let mut child = Command::new("age-keygen")
        .arg("-y")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("age-keygen does not run");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{line}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "age-keygen -y refused the line");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn keygen_hybrid_appends_beside_an_existing_identity_and_prints_only_the_recipient() {
    let fixture = Fixture::new();
    let file = identity_file(&fixture);

    let plain =
        keygen(&fixture, &file, &["--kind", "age", "--classic"]).expect_success("classic keygen");
    let first = std::fs::read(&file).unwrap();
    let hybrid = keygen(&fixture, &file, &["--kind", "age"]).expect_success("default keygen");
    let after = std::fs::read(&file).unwrap();

    assert!(
        after.starts_with(&first),
        "the hybrid mint rewrote the identity already there"
    );
    let added = String::from_utf8(after[first.len()..].to_vec()).unwrap();
    let private: Vec<&str> = added
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("AGE-SECRET-KEY"))
        .collect();
    assert_eq!(private.len(), 1, "not exactly one identity was appended");
    assert!(
        private[0].starts_with("AGE-SECRET-KEY-PQ-1"),
        "the appended identity is not a hybrid one"
    );

    let recipient = recipient_of_line(private[0]);
    assert!(recipient.starts_with("age1pq1"), "not a hybrid recipient");
    hybrid.says(&format!("Public recipient: {recipient}\n"));
    for run in [&plain, &hybrid] {
        run.silent_about("AGE-SECRET-KEY");
    }

    let shown = keygen(&fixture, &file, &["--show"]).expect_success("keygen --show");
    assert_eq!(
        shown.output(),
        format!("{recipient}\n"),
        "keygen --show does not name the hybrid recipient"
    );
}

#[test]
fn keygen_hybrid_outside_the_age_profile_is_a_usage_error() {
    let fixture = Fixture::new();
    let file = identity_file(&fixture);
    keygen(&fixture, &file, &["--kind", "age"]).expect_success("plain keygen");
    let before = std::fs::read(&file).unwrap();

    for arguments in [
        &["--kind", "pgp", "--hybrid"][..],
        &["--kind", "pgp", "--classic"][..],
        &["--show", "--classic"][..],
        &["--kind", "age", "--hybrid", "--classic"][..],
        &["--classic", "--hybrid"][..],
    ] {
        keygen(&fixture, &file, arguments)
            .expect_refusal("a kind flag outside an age mint, or two of them")
            .says("keygen --kind age [--hybrid|--classic]");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            before,
            "a refused kind flag changed the identity file"
        );
    }
}

#[test]
fn keygen_help_states_the_hybrid_cost_and_reader_floor() {
    let fixture = Fixture::new();
    let help = fixture.run(&["keygen", "-h"]).expect_success("keygen -h");
    help.says("--hybrid");
    help.says("--classic");
    help.says("3.12.0");
    help.says("1.3.0");
}

/// The private lines `file` holds.
fn identities_in(file: &Path) -> Vec<String> {
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("AGE-SECRET-KEY"))
        .map(str::to_owned)
        .collect()
}

/// A `/bin/sh` stand-in for `age-keygen`, named `name` in the fixture's scratch.
fn keygen_stand_in(fixture: &Fixture, name: &str, body: &str) -> PathBuf {
    let directory = fixture.scratch_dir("keygen-stand-ins");
    let program = directory.join(name);
    std::fs::write(&program, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    program
}

/// Plain `--kind age` mints a hybrid identity and `--classic` a classic X25519
/// one, each asked for by name, so the kind does not follow the default of the
/// age that happens to be on `PATH`: age 1.3 mints classic unflagged and age
/// 1.4 mints hybrid.
#[test]
fn the_kind_minted_is_the_kind_asked_for_by_name() {
    let fixture = Fixture::new();
    let file = identity_file(&fixture);
    let calls = fixture.scratch_dir("keygen-calls").join("argv");
    let recording = keygen_stand_in(
        &fixture,
        "recording-age-keygen",
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\nexec age-keygen \"$@\"\n",
            calls.display()
        ),
    );
    let run = |arguments: &[&str]| {
        let mut full = vec!["keygen"];
        full.extend_from_slice(arguments);
        fixture.run_env(
            &full,
            None,
            &[
                ("SAFIX_AGE_KEY_FILE", file.to_str().unwrap()),
                ("SAFIX_AGE_KEYGEN", recording.to_str().unwrap()),
            ],
        )
    };

    run(&["--kind", "age", "--classic"]).expect_success("classic keygen");
    run(&["--kind", "age"]).expect_success("default keygen");

    let identities = identities_in(&file);
    assert_eq!(identities.len(), 2, "not one identity per mint");
    assert!(
        identities[0].starts_with("AGE-SECRET-KEY-1"),
        "--classic minted something other than a classic identity"
    );
    assert!(
        !recipient_of_line(&identities[0]).starts_with("age1pq1"),
        "--classic keygen's recipient is a hybrid one"
    );
    assert!(
        identities[1].starts_with("AGE-SECRET-KEY-PQ-1"),
        "plain keygen minted something other than a hybrid identity"
    );
    let mints: Vec<String> = std::fs::read_to_string(&calls)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("-pq"))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        mints,
        ["-pq=false", "-pq=true"],
        "the kind was not asked for by name"
    );
}

/// An `age-keygen` that cannot mint the kind asked for is refused, naming both
/// kinds, and nothing is appended: one older than age 1.3 knows no `-pq` and
/// mints classic alone, and one that ignores the request mints its default.
#[test]
fn an_age_keygen_that_cannot_honour_the_kind_is_refused_and_appends_nothing() {
    let fixture = Fixture::new();
    let file = identity_file(&fixture);
    let classic_only = keygen_stand_in(
        &fixture,
        "classic-only-age-keygen",
        "case \"$1\" in\n\
         --help) echo 'Usage: age-keygen [-o OUTPUT]' >&2; exit 0 ;;\n\
         -y) exec age-keygen \"$@\" ;;\n\
         -*) echo \"flag provided but not defined: $1\" >&2; exit 2 ;;\n\
         esac\n\
         exec age-keygen -pq=false\n",
    );
    let hybrid_only = keygen_stand_in(
        &fixture,
        "hybrid-only-age-keygen",
        "case \"$1\" in\n\
         --help) echo 'Usage: age-keygen [-pq=false] [-o OUTPUT]' >&2; exit 0 ;;\n\
         -y) exec age-keygen \"$@\" ;;\n\
         esac\n\
         exec age-keygen -pq=true\n",
    );

    for (program, arguments, requested, minted) in [
        (
            &classic_only,
            &["keygen", "--kind", "age"][..],
            "hybrid post-quantum",
            "classic X25519",
        ),
        (
            &hybrid_only,
            &["keygen", "--kind", "age", "--classic"][..],
            "classic X25519",
            "hybrid post-quantum",
        ),
    ] {
        let refused = fixture.run_graphical_env(
            arguments,
            &[
                ("SAFIX_AGE_KEY_FILE", file.to_str().unwrap()),
                ("SAFIX_AGE_KEYGEN", program.to_str().unwrap()),
            ],
        );
        assert_eq!(refused.code, Some(1), "{}", refused.combined());
        assert_eq!(refused.refusal_code(), "keygen_kind_mismatch");
        refused
            .says(&format!("age-keygen minted a {minted} identity;"))
            .says(&format!(
                "a {requested} one was asked for, and nothing was appended."
            ))
            .silent_about("AGE-SECRET-KEY");
        assert!(
            !file.exists(),
            "a refused mint left an identity file behind"
        );
    }
}
