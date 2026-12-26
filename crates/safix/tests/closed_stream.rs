//! A run whose output nobody reads any more: `safix list | head -1` after
//! `head` has exited.
//!
//! Each run here is handed a pipe whose read end was closed before the run
//! started, so its first write fails with `EPIPE` and there is no race between
//! the reader going away and the run writing. Each is held to the same things
//! an interrupted run is: the status a shell reports for a process ended by
//! `SIGPIPE`, no panic, and a repository that either holds the whole of what
//! the run did or none of it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::os::fd::OwnedFd;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use harness::Fixture;
use rustix::event::{PollFd, PollFlags, Timespec};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// The status a shell reports for a process ended by `SIGPIPE`.
const CLOSED: i32 = 141;

/// The write end of a pipe nobody will ever read.
///
/// The tests here run at once, and a process another test is starting holds a
/// copy of the read end until its exec closes it. So the pipe is handed over
/// once the kernel reports on the write end that no read end is left, or after
/// `SETTLE`. Linux reports it as an error whatever was asked for. With a wait
/// that asked for nothing and had no limit, these tests hung on a macOS
/// runner, so the pipe is also asked whether it is writable, and a kernel that
/// answers neither question costs `SETTLE` and leaves the pipe as it was
/// before any wait existed.
fn closed_pipe() -> OwnedFd {
    const SETTLE: Duration = Duration::from_secs(2);
    let pause = Timespec::try_from(Duration::from_millis(10)).unwrap();
    let at_once = Timespec::try_from(Duration::ZERO).unwrap();

    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    let started = Instant::now();
    while started.elapsed() < SETTLE {
        let gone = PollFlags::ERR | PollFlags::HUP;
        let mut quiet = [PollFd::new(&write, PollFlags::empty())];
        rustix::event::poll(&mut quiet, Some(&pause)).unwrap();
        if quiet[0].revents().intersects(gone) {
            break;
        }
        let mut writable = [PollFd::new(&write, PollFlags::OUT)];
        rustix::event::poll(&mut writable, Some(&at_once)).unwrap();
        if writable[0].revents().intersects(gone) {
            break;
        }
    }
    write.into()
}

/// A repository declaring alice and the given `[profiles.default]` lines, with
/// its policy written and everything committed.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.repo.join("safix.toml"),
        format!(
            "[project]\n\
             name = \"demo\"\n\
             revision = \"1.0\"\n\
             \n\
             [users.alice]\n\
             recipient = \"{}\"\n\
             \n\
             [profiles.default]\n\
             {entries}\n",
            fixture.alice
        ),
    )
    .unwrap();
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "declare in safix.toml"]);
    fixture
        .run_env(&["fix", "--yes"], None, &[NO_NIX])
        .expect_success("fix writes the policy");
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "-m", "policy"]);
    fixture
}

/// Run with standard output closed and standard error read.
fn with_stdout_closed(fixture: &Fixture, arguments: &[&str]) -> Output {
    let mut command = fixture.command(arguments);
    command
        .env(NO_NIX.0, NO_NIX.1)
        .stdin(Stdio::null())
        .stdout(Stdio::from(closed_pipe()))
        .stderr(Stdio::piped());
    command.output().unwrap()
}

/// Run with both streams on one closed pipe, as `safix … 2>&1 | head -4` after
/// `head` has exited.
fn with_both_closed(fixture: &Fixture, arguments: &[&str]) -> Output {
    let pipe = closed_pipe();
    let mut command = fixture.command(arguments);
    command
        .env(NO_NIX.0, NO_NIX.1)
        .stdin(Stdio::null())
        .stdout(Stdio::from(pipe.try_clone().unwrap()))
        .stderr(Stdio::from(pipe));
    command.output().unwrap()
}

#[test]
fn a_listing_nobody_reads_ends_quietly_with_the_pipe_status() {
    let fixture = declared("API_KEY = {}");
    let before = fixture.head();

    let output = with_stdout_closed(&fixture, &["list", "alice"]);

    assert_eq!(output.status.code(), Some(CLOSED));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(fixture.head(), before);
    assert_eq!(fixture.status(), "");
}

#[test]
fn a_json_document_nobody_reads_ends_with_the_pipe_status() {
    let fixture = declared("API_KEY = {}");

    let output = with_stdout_closed(&fixture, &["list", "alice", "--json"]);

    assert_eq!(output.status.code(), Some(CLOSED));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

/// Help is standard output, so `safix --help | head -1` ends the way a listing
/// does once the reader is gone: the pipe status, no panic, nothing on
/// standard error.
#[test]
fn help_nobody_reads_ends_quietly_with_the_pipe_status() {
    let fixture = Fixture::new();

    for arguments in [&["--help"][..], &["list", "-h"][..]] {
        let output = with_stdout_closed(&fixture, arguments);

        assert_eq!(output.status.code(), Some(CLOSED), "{arguments:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{arguments:?}");
    }
}

/// The plan is written before anything is imported, so a reader that is
/// already gone ends the run before the first value is written, and the source
/// is still there to import from.
#[test]
fn an_import_nobody_reads_starts_nothing_and_keeps_the_source() {
    let fixture = declared("API_KEY = {}\nDB_URL = {}");
    let source = fixture.work.join("source.env");
    std::fs::write(&source, "API_KEY=canary-1\nDB_URL=canary-2\n").unwrap();
    let before = fixture.head();

    let output = with_both_closed(
        &fixture,
        &[
            "import",
            source.to_str().unwrap(),
            "--delete-source",
            "--yes",
        ],
    );

    assert_eq!(output.status.code(), Some(CLOSED));
    assert!(source.exists(), "the source was deleted");
    assert_eq!(fixture.head(), before);
    assert_eq!(fixture.status(), "");
}
