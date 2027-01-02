//! `safix sync ejson` through the real `ejson`, over a file and a key pair made
//! for the test.
//!
//! Absent rather than trivially green where ejson is not installed:
//! `checks.safix-ejson-cli` supplies it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{ALICE_FILE, Fixture};
use serde_json::json;

#[test]
fn a_pull_reads_one_value_of_a_real_file() {
    let Ok(version) = harness::confined("ejson").arg("--version").output() else {
        println!("ejson is not installed; this test asserts nothing about it on this machine");
        return;
    };
    assert!(version.status.success());

    let mut fixture = Fixture::new();
    let keys = fixture.scratch_dir("ejson-keys");
    let keydir = keys.to_string_lossy().into_owned();
    let ejson = |arguments: &[&str]| {
        let finished = harness::confined("ejson")
            .args(["--keydir", &keydir])
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            finished.status.success(),
            "ejson {arguments:?}: {finished:?}"
        );
        String::from_utf8(finished.stdout).unwrap()
    };
    let public = ejson(&["keygen", "--write"]);
    fixture.write(
        "app.ejson",
        &format!(
            r#"{{"_public_key":"{}","api":{{"token":"line one\nline \"two\"\n"}},"other":"unrelated-value"}}"#,
            public.trim()
        ),
    );
    let file = fixture.repo.join("app.ejson");
    ejson(&["encrypt", &file.to_string_lossy()]);
    let encrypted = std::fs::read_to_string(&file).unwrap();
    assert!(!encrypted.contains("line one"));

    fixture.seed_output("token", ALICE_FILE);
    fixture.seed_store_mapping(
        "ejson",
        "web",
        "ejson-to-safix",
        ("alice", "token"),
        &json!({ "file": "app.ejson", "key": "api/token" }),
        &json!({}),
    );
    fixture.store_settings_are("ejson", json!({ "keydir": keydir }));
    let env = [("SAFIX_EJSON", "ejson")];
    fixture
        .run_sync(&["sync", "ejson"], "", &env)
        .expect_success("a pull")
        .says("pulled")
        .silent_about("unrelated-value");
    assert_eq!(
        fixture.exact_value(ALICE_FILE, "token"),
        "line one\nline \"two\"\n"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), encrypted);

    let empty = fixture.scratch_dir("no-keys");
    fixture.store_settings_are("ejson", json!({ "keydir": empty }));
    fixture
        .run_sync(&["sync", "ejson"], "", &env)
        .expect_refusal("a key directory without the key")
        .says("couldn't read key file");
}

#[path = "support/store_cases.rs"]
mod cases;

#[test]
fn supported_store_contract() {
    if !cases::enabled() {
        return;
    }
    cases::modes("ejson", |mode| {
        let mut f = Fixture::new();
        let keys = f.scratch_dir("matrix-keys");
        let generated = harness::confined("ejson")
            .arg("--keydir")
            .arg(&keys)
            .args(["keygen", "--write"])
            .output()
            .unwrap();
        assert!(generated.status.success());
        let public = String::from_utf8(generated.stdout).unwrap();
        f.seed_output("token", ALICE_FILE);
        f.seed_store_mapping(
            "ejson",
            "item",
            mode,
            ("alice", "token"),
            &json!({"file":"app.ejson", "key":"token"}),
            &json!({}),
        );
        f.store_settings_are("ejson", json!({"keydir": keys}));
        cases::Cases {
            fixture: &f,
            target: "ejson",
            env: &[],
            feed: "",
            other: &|text| {
                use std::io::Write as _;
                let plain =
                    serde_json::to_vec(&json!({"_public_key": public.trim(), "token":text}))
                        .unwrap();
                // ejson reopens its input to write ciphertext. Unlink the pipe
                // once the reader has opened it: only ciphertext gets a file.
                let input = f.scratch("encrypt.ejson");
                assert!(
                    harness::confined("mkfifo")
                        .arg(&input)
                        .status()
                        .unwrap()
                        .success()
                );
                let mut child = harness::confined("ejson")
                    .arg("encrypt")
                    .arg(&input)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                let mut writer = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&input)
                    .unwrap();
                std::fs::remove_file(&input).unwrap();
                writer.write_all(&plain).unwrap();
                drop(writer);
                assert!(child.wait().unwrap().success());
                std::fs::rename(&input, f.repo.join("app.ejson")).unwrap();
            },
        }
        .at_address(
            mode,
            |moved| Fixture::relocate(&f.repo.join("app.ejson"), moved),
            None,
        );
    });
}
