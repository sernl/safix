//! The real `lpass`, built against the mock server its own test suite links,
//! answering the invocations the lastpass target makes.
//!
//! `lastpass_cli.rs` drives safix against `tests/support/lpass-stub.rs`, and a
//! stub answers what it was written to answer. This target is the other half:
//! `lastpass-cli`'s `lpass-test` executable is the client compiled with
//! `-DTEST_BUILD`, which replaces its HTTP layer with `test/http_mock.c`, a
//! fixed vault for `user@example.com` with the password `123456`. It needs no
//! network and no account, so `checks.safix-lastpass-mock` builds it from the
//! source nixpkgs packages and runs this file against it.
//!
//! Each test logs in to its own `LPASS_HOME` with `--plaintext-key` and
//! `LPASS_AGENT_DISABLE=1`, so no agent process outlives it, and every
//! invocation names that home: the operator's own configuration is never read.
//!
//! The executable is named by `SAFIX_TEST_LPASS_MOCK`. Where it is not set the
//! tests say so and return, unless `SAFIX_TEST_REQUIRE_LPASS_MOCK` is set, in
//! which case its absence fails them: the flake check sets both.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// One logged-in client in a home of its own, removed when dropped.
struct Client {
    program: PathBuf,
    home: PathBuf,
}

impl Client {
    /// A client logged in to the mock vault, or none where the executable is
    /// not named.
    fn logged_in(test: &str) -> Option<Self> {
        let Some(program) = std::env::var_os("SAFIX_TEST_LPASS_MOCK") else {
            assert!(
                std::env::var_os("SAFIX_TEST_REQUIRE_LPASS_MOCK").is_none(),
                "SAFIX_TEST_REQUIRE_LPASS_MOCK is set and SAFIX_TEST_LPASS_MOCK names no lpass-test"
            );
            eprintln!("{test}: skipped, SAFIX_TEST_LPASS_MOCK names no lpass-test");
            return None;
        };
        let home = std::env::temp_dir().join(format!(
            "safix-lpass-mock-{}-{test}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let askpass = home.join("askpass");
        std::fs::write(&askpass, "#!/bin/sh\necho 123456\n").unwrap();
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
        let client = Self {
            program: PathBuf::from(program),
            home,
        };
        let before = client.run(&["sync", "--color=never"], None);
        assert!(!before.status.success(), "a fresh home is logged in");
        assert!(
            String::from_utf8_lossy(&before.stderr).contains("Could not find decryption key"),
            "{}",
            said(&before)
        );
        let login = client.run_with_askpass(
            &["login", "--plaintext-key", "--force", "user@example.com"],
            &askpass,
        );
        assert!(login.status.success(), "login failed: {}", said(&login));
        // The refresh a run starts with, which downloads the vault.
        let refreshed = client.run(&["ls", "--sync=now", "--color=never", "--format=%aN"], None);
        assert!(refreshed.status.success(), "refresh failed: {}", said(&refreshed));
        Some(client)
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(arguments)
            .env("LPASS_HOME", &self.home)
            .env("LPASS_AGENT_DISABLE", "1")
            .env("LPASS_ASKPASS", "false")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run_with_askpass(&self, arguments: &[&str], askpass: &Path) -> Output {
        let mut command = self.command(arguments);
        command.env("LPASS_ASKPASS", askpass).stdin(Stdio::null());
        command.output().unwrap()
    }

    /// One invocation, `input` on standard input or standard input at its end.
    fn run(&self, arguments: &[&str], input: Option<&[u8]>) -> Output {
        let mut command = self.command(arguments);
        command.stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let mut child = command.spawn().unwrap();
        if let Some(bytes) = input {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(bytes).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn edit(&self, flag: &str, name: &str, input: &[u8]) -> Output {
        self.run(
            &["edit", "--sync=no", "--non-interactive", "--color=never", flag, name],
            Some(input),
        )
    }

    fn show(&self, name: &str) -> Output {
        self.run(&["show", "--sync=no", "--json", "--color=never", name], None)
    }

    /// The one account `show --json` prints for a name.
    fn account(&self, name: &str) -> serde_json::Value {
        let shown = self.show(name);
        assert!(shown.status.success(), "show {name}: {}", said(&shown));
        let mut accounts: Vec<serde_json::Value> =
            serde_json::from_slice(&shown.stdout).unwrap();
        assert_eq!(accounts.len(), 1);
        accounts.pop().unwrap()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn edit_reads_to_the_end_of_input_and_drops_exactly_one_newline() {
    let Some(client) = Client::logged_in("newline") else {
        return;
    };
    let created = client.edit("--password", "safix/grafana", b"first\nsecond\n\n");
    assert!(created.status.success(), "{}", said(&created));
    let account = client.account("safix/grafana");
    assert_eq!(account["password"], "first\nsecond\n");
    assert_eq!(account["fullname"], "safix/grafana");
    assert_eq!(account["name"], "grafana");

    // A field edit on the account the first edit created finds it by its full
    // name and changes that field alone.
    for (flag, key) in [("--username", "username"), ("--url", "url"), ("--notes", "note")] {
        let edited = client.edit(flag, "safix/grafana", format!("{key}-value\n").as_bytes());
        assert!(edited.status.success(), "{flag}: {}", said(&edited));
    }
    let account = client.account("safix/grafana");
    assert_eq!(account["username"], "username-value");
    assert_eq!(account["url"], "url-value");
    assert_eq!(account["note"], "note-value");
    assert_eq!(account["password"], "first\nsecond\n");
}

#[test]
fn show_exits_zero_when_several_accounts_match_and_dies_when_none_does() {
    let Some(client) = Client::logged_in("several") else {
        return;
    };
    for folder in ["one", "two"] {
        let created = client.edit("--password", &format!("{folder}/grafana"), b"value\n");
        assert!(created.status.success(), "{}", said(&created));
    }
    let several = client.show("grafana");
    assert_eq!(several.status.code(), Some(0), "{}", said(&several));
    assert!(
        String::from_utf8_lossy(&several.stdout).starts_with("Multiple matches found."),
        "{}",
        said(&several)
    );

    let absent = client.show("safix/absent");
    assert!(!absent.status.success());
    assert!(
        String::from_utf8_lossy(&absent.stderr).contains("Could not find specified account"),
        "{}",
        said(&absent)
    );

    // An edit naming several dies rather than choosing.
    let refused = client.edit("--password", "grafana", b"other\n");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Multiple matches found"));
}

#[test]
fn field_edits_are_refused_on_a_site_account() {
    let Some(client) = Client::logged_in("field") else {
        return;
    };
    let created = client.edit("--password", "safix/grafana", b"value\n");
    assert!(created.status.success(), "{}", said(&created));
    let refused = client.edit("--field=safix-sync-state", "safix/grafana", b"memory\n");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("Editing fields of entries that are not secure notes is currently not supported"),
        "{}",
        said(&refused)
    );
}

#[test]
fn ls_prints_one_full_name_per_line_under_a_folder() {
    let Some(client) = Client::logged_in("ls") else {
        return;
    };
    for name in ["safix/grafana", "safix/grafana.safix-sync-state", "other/deck"] {
        let created = client.edit("--password", name, b"value\n");
        assert!(created.status.success(), "{}", said(&created));
    }
    let listed = client.run(&["ls", "--sync=no", "--color=never", "--format=%aN", "safix"], None);
    assert!(listed.status.success(), "{}", said(&listed));
    let mut lines: Vec<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter(|line| !line.ends_with('/'))
        .map(str::to_owned)
        .collect();
    lines.sort();
    assert_eq!(lines, ["safix/grafana", "safix/grafana.safix-sync-state"]);
}

#[test]
fn sync_sends_without_downloading_and_judges_a_plaintext_key_logged_in() {
    let Some(client) = Client::logged_in("sync") else {
        return;
    };
    // `status` asks the agent alone, so a plaintext-key login reads as signed
    // out there while every other command finds the key.
    let status = client.run(&["status", "--quiet"], None);
    assert_eq!(status.status.code(), Some(1), "{}", said(&status));

    let created = client.edit("--password", "safix/grafana", b"local edit\n");
    assert!(created.status.success(), "{}", said(&created));
    let sent = client.run(&["sync", "--color=never"], None);
    assert!(sent.status.success(), "{}", said(&sent));
    assert_eq!(client.account("safix/grafana")["password"], "local edit");

    // Without the key file, the askpass that answers nothing is asked.
    std::fs::remove_file(client.home.join("plaintext_key")).unwrap();
    let locked = client.run(&["sync", "--color=never"], None);
    assert!(!locked.status.success());
    assert!(
        String::from_utf8_lossy(&locked.stderr).contains("Unable to retrieve password from askpass"),
        "{}",
        said(&locked)
    );
}
