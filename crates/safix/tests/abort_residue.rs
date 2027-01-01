//! What an interrupted write leaves behind, which is nothing.
//!
//! This is the retired `differential-abort` mode re-expressed as what it always
//! was. It never compared two runtimes — the shell runtime acted on no signal in
//! any of these windows — so it loses nothing by driving one, and gains the
//! ability to say what the runtime must do rather than that both did the same.
//!
//! A write has four windows a signal can arrive in: waiting for the value,
//! waiting for the confirmation, waiting for either under a signal that is not
//! `SIGINT`, and waiting for sops while it holds the candidate document open.
//! The last is the one the whole scratch discipline exists for, and it is a
//! fixture rather than a race here: sops is a shim that signals the runtime
//! itself, from inside the window, and then finishes normally.
//!
//! Each window is held to five things: the exit status the signal implies, a
//! repository identical to the one the run found, no candidate document left
//! beside the target, no definition record for a value that was never committed,
//! and the typed value present in no file under the repository or under the run's
//! temporary directory.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::{
    ALICE_FILE, Addressee, Fixture, SHARED_FILE, descendants_named, kill_processes, real_sops, shim,
};
use rustix::process::Signal;

#[test]
fn a_signal_closes_staging_before_and_after_the_sweep() {
    use safix_core::{Secret, scratch, staging::Staging};
    use signal_hook::consts::SIGTERM;
    use std::path::Path;

    let fixture = Fixture::new();
    let mount = fixture.staging_dir();
    if !harness::confined_here(
        "a_signal_closes_staging_before_and_after_the_sweep",
        &[("SAFIX_STAGING_DIR", mount.to_str().unwrap())],
    ) {
        assert_eq!(fixture.staging_roots(), [] as [std::path::PathBuf; 0]);
        return;
    }
    let stage = Staging::establish(true).unwrap();
    let value = Secret::read_from(&mut &b"fixture"[..]).unwrap();
    stage.write(Path::new("in/first"), &value).unwrap();
    let record = std::sync::Arc::clone(scratch::signal_record());
    signal_hook::flag::register_usize(SIGTERM, record, 143).unwrap();
    signal_hook::low_level::raise(SIGTERM).unwrap();
    assert_eq!(scratch::interrupted(), Some(143));
    let refuses = || {
        assert!(stage.write(Path::new("in/next"), &value).is_err());
        assert!(stage.write_read_only(Path::new("other"), &value).is_err());
        assert!(stage.directory(Path::new("new/dir")).is_err());
        assert!(Staging::establish(true).is_err());
    };
    refuses();
    scratch::cleanup();
    refuses();
    assert!(!stage.root().exists());
}

/// The directory the shared file would need, which no run before this one has
/// made.
const SHARED_DIR: &str = "secrets/safix/shared/alice,bob";

/// `SIGINT` while the value is being waited for.
///
/// The candidate document already exists at this point — `set` creates it before
/// it asks, so that a file it cannot create is refused before the operator
/// types — which is what makes "no candidate is left behind" a claim about a
/// sweep rather than about a file that was never made.
#[test]
fn a_signal_at_the_value_prompt_leaves_the_repository_as_it_found_it() {
    let fixture = Fixture::new();
    let before = fixture.head();

    let run = fixture.interrupt_when(
        &|pid| fixture.waiting_with_a_candidate(pid),
        Signal::INT,
        Addressee::Group,
        &["set", "alice", "wifi-psk"],
        "",
        &[],
    );

    assert_eq!(
        run.code,
        Some(130),
        "an interrupted run exits 130; stderr: {}",
        run.stderr
    );
    assert_pristine(&fixture, &before, "CANARY-never-typed");
    assert!(
        !fixture.exists(SHARED_DIR),
        "the directory the run made for the file it did not write survived it"
    );
}

/// `SIGINT` while the confirmation is being waited for.
///
/// The value has been read by this point and is in the runtime's memory, which
/// is the difference between this window and the one above: what must not
/// survive is something the run actually holds.
#[test]
fn a_signal_at_the_confirmation_leaves_no_trace_of_the_value_already_typed() {
    let fixture = Fixture::new();
    let before = fixture.head();

    let run = fixture.interrupt_when(
        &|pid| fixture.waiting_with_a_candidate(pid),
        Signal::INT,
        Addressee::Group,
        &["set", "alice", "wifi-psk"],
        "CANARY-typed-once\n",
        &[],
    );

    assert_eq!(
        run.code,
        Some(130),
        "an interrupted run exits 130; stderr: {}",
        run.stderr
    );
    run.silent_about("CANARY-typed-once");
    assert_pristine(&fixture, &before, "CANARY-typed-once");
}

/// `SIGTERM`, which is the signal a supervisor sends and which must be answered
/// the same way with the status that names it.
#[test]
fn a_termination_is_answered_the_same_way_and_exits_143() {
    let fixture = Fixture::new();
    let before = fixture.head();

    let run = fixture.interrupt_when(
        &|pid| fixture.waiting_with_a_candidate(pid),
        Signal::TERM,
        Addressee::Group,
        &["set", "alice", "wifi-psk"],
        "",
        &[],
    );

    assert_eq!(run.code, Some(143), "a terminated run exits 143");
    assert_pristine(&fixture, &before, "CANARY-never-typed");
}

/// A keyboard interrupt while sops is creating the file is an interruption, not
/// a sops failure.
///
/// A terminal delivers `SIGINT` to the whole foreground group, so sops dies of
/// it at the same instant the runtime is signalled. The runtime's own thread
/// then finds a child that failed, and the handler thread is told of the
/// signal on its own schedule; whichever reaches its exit first decides
/// whether the operator sees their Ctrl-C answered with 130 or a sops failure
/// answered with 1.
///
/// The sops that creates the file is the `hold` shim, which announces itself
/// and waits for the signal, so the signal lands inside that call every time.
/// Waiting instead to see a real sops among the run's children was a race the
/// second and third macOS runs lost: it lives for milliseconds, and a run whose
/// sops was missed went on to wait for a value nobody would type.
#[test]
fn a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption() {
    let fixture = Fixture::new();
    let before = fixture.head();
    let started = fixture.scratch_dir("held-sops").join("started");
    let started_text = started.display().to_string();
    let sops = real_sops();

    let run = fixture.interrupt_when(
        &|_| started.exists(),
        Signal::INT,
        Addressee::Group,
        &["set", "alice", "wifi-psk"],
        "",
        &[
            ("SAFIX_SOPS", shim()),
            ("SAFIX_SHIM_ROLE", "hold"),
            ("SAFIX_SHIM_SOPS", &sops),
            // The creation is this run's only `sops encrypt`: no value is
            // typed, so the write that would follow it is never reached.
            ("SAFIX_SHIM_HOLD", "encrypt"),
            ("SAFIX_SHIM_STARTED", &started_text),
        ],
    );

    assert!(
        started.exists(),
        "the run never ran sops to create the file, so the window was never reached\n{}",
        run.shown()
    );

    assert_eq!(
        run.code,
        Some(130),
        "an interrupted run exits 130; stderr: {}",
        run.stderr
    );
    run.silent_about("sops could not create");
    assert_pristine(&fixture, &before, "CANARY-never-typed");
    assert!(
        !fixture.exists(SHARED_DIR),
        "the directory the run made for the file it did not write survived it"
    );
}

/// `SIGINT` while sops holds the candidate document open.
///
/// The window the scratch discipline exists for. The run has to wait for its
/// child before it can sweep, and has to stop before the rename: a candidate
/// that was fully written and then renamed would be a value committed by a run
/// the operator interrupted.
///
/// The target already holds a value, so the claim is not merely that nothing was
/// created — it is that the file's bytes are the ones the run found and the key
/// still reads back the value it held.
///
/// The signal comes from inside sops rather than from a timer, which is what
/// makes this a fixture rather than a race: sops settles into being waited on,
/// signals the runtime alone, stays running for a moment, and then does the real
/// work and exits normally. So the status under test is the run's own decision
/// about having been interrupted, not a report of a child that died.
///
/// Both answers are on standard input before the run starts, so a run that did
/// not stop here would commit the second value; the exit status and the
/// unchanged value are what rule that out. Neutralizing the signal was observed
/// to fail here, with the run exiting 0.
#[test]
fn a_signal_during_encryption_stops_before_the_rename() {
    let fixture = Fixture::new();
    fixture
        .set("alice", "api-token", "CANARY-first-value")
        .expect_success("the value the interrupted run must not replace");

    let before = fixture.head();
    let untouched = fixture.read(ALICE_FILE);

    let sops = real_sops();
    let run = fixture.run_env(
        &["set", "alice", "api-token"],
        Some("CANARY-second-value\nCANARY-second-value\n"),
        &[
            ("SAFIX_SOPS", shim()),
            ("SAFIX_SHIM_ROLE", "interrupt"),
            ("SAFIX_SHIM_SOPS", &sops),
            // Only in front of `sops set`, which is the invocation that holds
            // the candidate open. Sent in front of every invocation, the signal
            // would land in whichever window the run reached first.
            ("SAFIX_SHIM_HOLD", "set"),
        ],
    );

    assert_eq!(
        run.code,
        Some(130),
        "an interrupted run exits 130; stderr: {}",
        run.stderr
    );
    assert_eq!(
        fixture.read(ALICE_FILE),
        untouched,
        "the interrupted run changed the file it was writing into"
    );
    assert_eq!(
        fixture.value(ALICE_FILE, "api-token"),
        "CANARY-first-value",
        "the interrupted run replaced the value that was there"
    );
    assert_pristine(&fixture, &before, "CANARY-second-value");
}

/// The five things every interrupted run is held to.
fn assert_pristine(fixture: &Fixture, before: &str, value: &str) {
    assert_eq!(
        fixture.head(),
        before,
        "the interrupted run committed something"
    );
    assert_eq!(
        fixture.status(),
        "",
        "the interrupted run left the working tree dirty"
    );
    assert!(
        !fixture.exists(SHARED_FILE),
        "the interrupted run wrote the file"
    );

    // A record asserts that a value was minted under a declaration. An
    // interrupted run minted nothing it committed, so a record left behind would
    // be an assertion about a mint this repository never made — and `check` would
    // then report drift against a value that is not there. The tree itself may
    // exist: a value a fixture committed before the run carries a stamp record
    // there, and the head-and-status assertions above hold that the run added
    // nothing beside it.
    assert!(
        !fixture.exists("state/safix/definitions/alice/api-token"),
        "the interrupted run left a definition record for a value it did not commit"
    );

    let candidates = fixture.scratch_files();
    assert!(
        candidates.is_empty(),
        "the interrupted run left a candidate document behind: {candidates:?}"
    );

    if let Some(path) = fixture.holds_anywhere(value) {
        panic!("the interrupted run left the value in {}", path.display());
    }
}

/// A signal while a generator's script is running leaves no staging root.
///
/// The window the 0.2 contract opened, and the one it is worth having a drill
/// for: from the moment the staging root is created until the run returns, a
/// directory on tmpfs holds every input and every output in the clear. `Drop`
/// covers a return, an error and a panic; a signal is not any of those, and the
/// only thing that covers it is the registration made *before* the directory
/// exists, swept from the handler.
///
/// The script sleeps so the signal has somewhere to land, and writes its output
/// first so the root is populated when it does — a sweep that skipped a
/// non-empty directory would pass over exactly the case this exists for. The
/// signal is sent once that output is seen in the staging root, and the group
/// signal ends the `sleep` with the rest, so its five minutes are only a bound
/// on a script an abandoned test leaves behind.
///
/// Both signals, because they take different paths out: `SIGINT` exits 130 and
/// `SIGTERM` exits 143, and the sweep is what they share.
#[test]
fn a_signal_during_a_generator_leaves_no_staging_root() {
    if !harness::envelope_or_skip() {
        return;
    }
    for (signal, name, status) in [(Signal::INT, "INT", 130), (Signal::TERM, "TERM", 143)] {
        let mut fixture = Fixture::new();
        let before = fixture.head();

        fixture.seed_generator(
            "slow",
            ALICE_FILE,
            &[],
            &serde_json::json!({
                "dependencies": [], "description": null,
                "files": {}, "prompts": {}, "share": false,
                "network": false,
                "runtimeInputs": [],
                "script": "printf 'CANARY-mid-generation' > \"$out/slow\"; sleep 300",
                "validation": null,
            }),
        );

        let run = fixture.interrupt_when(
            &|_| fixture.holds_staged("CANARY-mid-generation"),
            signal,
            Addressee::Group,
            &["generate", "alice", "slow"],
            "",
            &[],
        );

        assert_eq!(
            run.code,
            Some(status),
            "a generator interrupted by SIG{name} exited {:?}\n{}",
            run.code,
            run.combined()
        );
        assert_eq!(
            fixture.head(),
            before,
            "a generator interrupted by SIG{name} committed"
        );
        assert!(
            fixture.staging_roots().is_empty(),
            "a generator interrupted by SIG{name} left a staging root"
        );
        assert_pristine(&fixture, &before, "CANARY-mid-generation");
    }
}

/// A signal while Infisical's client reads the value leaves no link behind.
///
/// The link's own guard covers a return and a refusal; only the registration
/// made before its directory exists covers a signal.
// Drill: making the directory with `DirBuilder` in place of
// `Staging::establish` turns this red.
#[test]
fn a_signal_during_an_infisical_write_leaves_no_link() {
    for (signal, status) in [(Signal::INT, 130), (Signal::TERM, 143)] {
        let mut fixture = Fixture::new();
        fixture.seed_output("token", ALICE_FILE);
        fixture.store_settings_are(
            "infisical",
            serde_json::json!({
                "address": "https://infisical.example.com", "project": "p-1",
                "environment": "prod", "path": "/backend",
            }),
        );
        fixture.seed_store_mapping(
            "infisical",
            "db",
            "safix-to-infisical",
            ("alice", "token"),
            &serde_json::json!({ "name": "DB_PASSWORD" }),
            &serde_json::json!({}),
        );
        fixture
            .set("alice", "token", "CANARY-in-the-pipe")
            .expect_success("seeding safix's side");
        let before = fixture.head();
        let holding = fixture.infisical_spool().join("holding");
        let mut environment = fixture.infisical_env();
        environment.push((
            "SAFIX_INFISICAL_STUB_HOLDS_A_WRITE".to_owned(),
            "1".to_owned(),
        ));

        // The client is ended only once the run is, or once it has had its
        // time to: a client that died first is one the run reports as a refusal.
        let writing = || {
            std::fs::read_to_string(&holding)
                .ok()
                .and_then(|line| line.trim_end().parse::<u32>().ok())
        };
        let release = || {
            let grace = std::time::Instant::now() + SWEEP_GRACE;
            while !fixture.staging_roots().is_empty() && std::time::Instant::now() < grace {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            kill_processes(writing().as_slice());
        };
        let run = fixture.interrupt_when(
            &|_| writing().is_some() && !fixture.staging_roots().is_empty(),
            signal,
            Addressee::CommandThen(&release),
            &["sync", "infisical"],
            "",
            &harness::borrowed(&environment),
        );

        assert_eq!(run.code, Some(status), "{}", run.combined());
        assert!(
            fixture.staging_roots().is_empty(),
            "the link's directory outlived signal {signal:?}"
        );
        assert_eq!(fixture.head(), before);
    }
}

/// `SIGHUP`, from a terminal that went away, and `SIGQUIT`, from `^\`, take
/// the same sweep and exit as a shell reports them. A caught `SIGQUIT` writes
/// no core image of a process that may hold plaintext.
///
/// Drill: removing `SIGQUIT` from the signals `abort::catch_signals` catches
/// turns this test red: the run dies by the signal and leaves its candidate
/// document in the working tree.
#[test]
fn a_hangup_and_a_quit_leave_the_repository_as_they_found_it() {
    for (signal, name, status) in [(Signal::HUP, "HUP", 129), (Signal::QUIT, "QUIT", 131)] {
        let fixture = Fixture::new();
        let before = fixture.head();
        let run = fixture.interrupt_when(
            &|pid| fixture.waiting_with_a_candidate(pid),
            signal,
            Addressee::Group,
            &["set", "alice", "wifi-psk"],
            "",
            &[],
        );
        assert_eq!(
            run.code,
            Some(status),
            "a run interrupted by SIG{name} exited {:?}\n{}",
            run.code,
            run.combined()
        );
        let cores: Vec<_> = std::fs::read_dir(&fixture.repo)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("core"))
            .collect();
        assert!(cores.is_empty(), "SIG{name} left a core image");
        assert_pristine(&fixture, &before, "CANARY-never-typed");
    }
}

/// A signal while a generator's script is running is not the script failing.
///
/// The window this exists for is narrow and the failure in it was quiet. A
/// script the operator interrupted is a child that died on a signal, so the
/// status the runtime waits on carries no exit code; read as an ordinary result
/// that is a failure, and the run ended with 1 and a sentence blaming the
/// generator for the operator's Ctrl-C.
///
/// Making that observable takes two things the earlier drill did not have.
///
/// The signal goes to the command alone rather than to its process group.
/// Signalled as a group, the script dies at the same instant the runtime does,
/// so there is no window in which a child of the runtime is still running —
/// which is exactly the window under test. The script writes its output and
/// then holds in a `sleep` it does not end itself; the signal is sent once
/// the output is seen in the staging root and that `sleep` is running, so the
/// script is inside its pause when it lands however slow the machine is.
///
/// And the assertion is inside the window rather than after it. Both the fixed
/// and the broken runtime exit 130 here, because the handler thread exits with
/// that status whatever the run's own thread concludes; the exit code alone can
/// therefore never separate them. What separates them is *when* the sweep runs.
/// The fix holds the quiescence lock across the script, so the handler cannot
/// sweep until the script has been waited on; without it the handler sweeps
/// immediately and takes the staging root out from under a script that is still
/// writing into it. So the script asks, after the signal has landed, whether its
/// own output directory is still there, and says the answer on its own standard
/// error. The test lets it ask by ending its `sleep` once the signal is
/// pending, after giving a broken handler [`SWEEP_GRACE`] to sweep, so a
/// handler that does not wait is seen to whatever the scheduling.
///
/// The answer travels on stderr rather than in a file the test reads afterwards,
/// and that is the envelope rather than a preference: a fragment's only writable
/// path is its staging root, which is the very directory under test, so a witness
/// file outside it cannot be written. What the contract does promise a fragment is
/// that anything it prints reaches the operator, and this rides that.
///
/// Observed red before the fix: the witness reads `swept`.
#[test]
fn a_signal_during_a_generator_does_not_sweep_the_root_the_script_is_using() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    let before = fixture.head();

    fixture.seed_generator(
        "slow",
        ALICE_FILE,
        &[],
        &serde_json::json!({
            "dependencies": [], "description": null,
            "files": {}, "prompts": {}, "share": false,
            "network": false,
            "runtimeInputs": [],
            // Writes its output, holds until the test ends its `sleep` (or
            // for five minutes, so it never outlives an abandoned test), then
            // reports whether `$out` survived. The non-zero exit is what the
            // run must *not* report: a runtime that read this status before
            // reading the interrupt would call it "generator failed (exit 3)".
            "script": "printf 'CANARY-mid-generation' > \"$out/slow\"\n\
                       sleep 300 || :\n\
                       if [ -d \"$out\" ]; then\n\
                         printf 'out-after-the-signal=present\\n' >&2\n\
                       else\n\
                         printf 'out-after-the-signal=swept\\n' >&2\n\
                       fi\n\
                       exit 3",
            "validation": null,
        }),
    );

    let held = std::cell::RefCell::new(Vec::new());
    let release = || {
        if cfg!(target_os = "macos") {
            return;
        }
        let grace = std::time::Instant::now() + SWEEP_GRACE;
        while fixture.holds_staged("CANARY-mid-generation") && std::time::Instant::now() < grace {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        kill_processes(&held.borrow());
    };
    let run = fixture.interrupt_when(
        &|pid| fixture.holds_staged("CANARY-mid-generation") && holding(pid, &held),
        Signal::INT,
        Addressee::CommandThen(&release),
        &["generate", "alice", "slow"],
        "",
        &[],
    );

    if cfg!(target_os = "macos") {
        // The whole group is terminated before the sweep, including the shell.
        run.silent_about("out-after-the-signal=present");
    } else {
        run.says("out-after-the-signal=present");
    }
    run.silent_about("out-after-the-signal=swept");
    assert_eq!(
        run.code,
        Some(130),
        "an interrupted generator exited {:?}\n{}",
        run.code,
        run.combined()
    );
    run.silent_about("generator 'slow' failed");
    assert_eq!(fixture.head(), before, "an interrupted generator committed");
    assert!(
        fixture.staging_roots().is_empty(),
        "an interrupted generator left a staging root"
    );
    assert_pristine(&fixture, &before, "CANARY-mid-generation");
}

/// Whether the run's fragment is holding in its `sleep`, noting that `sleep`
/// so the test can end it once the signal is pending.
fn holding(pid: u32, held: &std::cell::RefCell<Vec<u32>>) -> bool {
    let mut sleeping = descendants_named(pid, "sleep");
    // Darwin reports the executable behind the sleep symlink.
    if cfg!(target_os = "macos") && sleeping.is_empty() {
        sleeping = descendants_named(pid, "coreutils");
    }
    let reached = !sleeping.is_empty();
    *held.borrow_mut() = sleeping;
    reached
}

/// How long a test that holds a fragment past a command-only signal waits for
/// a broken handler to sweep the staging root before letting the fragment go
/// on. A sound handler cannot sweep while the fragment runs, so this is time
/// in which nothing should happen: it decides only how slow a broken handler
/// may be and still be caught, never whether a sound one passes.
const SWEEP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// A generator interrupted while sops holds its candidate open leaves no
/// definition record.
///
/// The window after the script has run and before the rename, the only one in
/// which the claim is not vacuous. Every window above it stops before the values
/// exist, so no record was ever due; here the script has run, the values are in
/// memory, the candidate document is staged, and the run is one rename away from
/// committing. A record that landed in this window would assert a mint whose value
/// the interrupted run did not commit, and the next `check` would report drift
/// against a value that is not there.
///
/// The signal comes from inside sops for the reason the `set` window above gives:
/// it is a fixture rather than a race. `generate` drives the same `sops set`, so
/// the same hold applies.
#[test]
fn a_generator_interrupted_during_encryption_leaves_no_definition_record() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    let before = fixture.head();

    fixture.seed_generator(
        "recorded",
        ALICE_FILE,
        &[],
        &serde_json::json!({
            "dependencies": [], "description": null,
            "files": {}, "prompts": {}, "share": false,
            "network": false,
            "runtimeInputs": [],
            "script": "printf 'CANARY-minted-not-committed' > \"$out/recorded\"",
            "validation": null,
        }),
    );

    let sops = real_sops();
    let run = fixture.run_env(
        &["generate", "alice", "recorded"],
        None,
        &[
            ("SAFIX_SOPS", shim()),
            ("SAFIX_SHIM_ROLE", "interrupt"),
            ("SAFIX_SHIM_SOPS", &sops),
            ("SAFIX_SHIM_HOLD", "set"),
        ],
    );

    assert_eq!(run.code, Some(130), "an interrupted mint exits 130");
    assert!(
        !fixture.exists("state/safix/definitions/alice/recorded"),
        "the interrupted mint recorded a definition for a value it did not commit"
    );
    assert_pristine(&fixture, &before, "CANARY-minted-not-committed");
}

/// A signal while a validation fragment is judging a candidate is not a
/// rejection.
///
/// The second window the same reading covers, and the one whose wrong answer is
/// the more misleading of the two: a run that reported the candidate rejected
/// would be telling the operator their value was judged and found wanting, when
/// nothing judged it.
///
/// This one carries coverage rather than severity. By the time a validation
/// runs, the staging root is already gone — it belongs to the mint that produced
/// the candidate — so there is no in-window observable of the kind the test
/// above uses, and both readings exit 130. What it holds is that the run says
/// nothing about a rejection, over the window that the quiescence lock the test
/// above proves is what keeps the run's own thread the one that answers. The
/// signal is sent once the validation's `sleep` is seen running, so it lands
/// inside the judgement rather than before it, where the claim would hold for
/// a run that never judged anything. That `sleep` holds until the test ends
/// it with the signal pending, so the window lasts until the signal whatever
/// the machine's speed, and the validation then rejects as it was written to.
#[test]
fn a_signal_during_a_validation_is_not_reported_as_a_rejection() {
    if !harness::envelope_or_skip() {
        return;
    }
    let mut fixture = Fixture::new();
    let before = fixture.head();

    fixture.seed_generator(
        "judged",
        ALICE_FILE,
        &[],
        &serde_json::json!({
            "dependencies": [], "description": null,
            "files": {}, "prompts": {}, "share": false,
            "network": false,
            "runtimeInputs": [],
            "script": "printf 'CANARY-judged' > \"$out/judged\"",
            // Five minutes, so it never outlives an abandoned test; the test
            // ends the `sleep` once its signal is pending.
            "validation": "sleep 300 || :; exit 1",
        }),
    );

    let held = std::cell::RefCell::new(Vec::new());
    let release = || {
        if !cfg!(target_os = "macos") {
            kill_processes(&held.borrow());
        }
    };
    let run = fixture.interrupt_when(
        &|pid| holding(pid, &held),
        Signal::TERM,
        Addressee::CommandThen(&release),
        &["generate", "alice", "judged"],
        "",
        &[],
    );

    assert_eq!(
        run.code,
        Some(143),
        "a terminated validation exited {:?}\n{}",
        run.code,
        run.combined()
    );
    run.silent_about("rejected");
    assert_eq!(fixture.head(), before, "a terminated validation committed");
    assert_pristine(&fixture, &before, "CANARY-judged");
}
