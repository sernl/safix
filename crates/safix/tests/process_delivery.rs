//! `safix run`: which entries reach the child, under which variables, and
//! what the child's environment does not inherit.
//!
//! Every repository here declares in `safix.toml`, so no nix is run; the child
//! is `sh`, which prints what it was given and nothing else.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::io::BufRead as _;
use std::process::Stdio;

use harness::{Fixture, Run};

/// No program by this name exists, so a run that evaluates anything fails.
const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

/// A repository declaring alice and the given `[profiles.default]` lines,
/// with a `backend` scope over `API_TOKEN` and `DB_PASSWORD`; the policy is
/// written and everything is committed.
fn declared(entries: &str) -> Fixture {
    let fixture = Fixture::new();
    let declarations = format!(
        "[project]\n\
         name = \"demo\"\n\
         revision = \"1.0\"\n\
         \n\
         [users.alice]\n\
         recipient = \"{alice}\"\n\
         \n\
         [profiles.default]\n\
         {entries}\n\
         {scope}",
        alice = fixture.alice,
        scope = if entries.contains("API_TOKEN") && entries.contains("DB_PASSWORD") {
            "\n[scopes.backend]\nsecrets = [\"API_TOKEN\", \"DB_PASSWORD\"]\n"
        } else {
            ""
        },
    );
    std::fs::write(fixture.repo.join("safix.toml"), declarations).unwrap();
    commit(&fixture, "declare in safix.toml");
    run(&fixture, &["fix", "--yes"], None).expect_success("fix writes the policy");
    commit(&fixture, "policy");
    fixture
}

/// The usual three entries: two in the scope and one outside it.
fn three() -> Fixture {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }\n\
         OTHER_KEY = { held_by = \"alice\" }",
    );
    for (name, value) in [
        ("api_token", "token-canary-1"),
        ("db_password", "password-canary-2"),
        ("other_key", "other-canary-3"),
    ] {
        run(&fixture, &["set", "alice", name], Some(value)).expect_success("set");
    }
    fixture
}

fn commit(fixture: &Fixture, message: &str) {
    fixture.git(&["add", "-A"]);
    fixture.git(&["commit", "-q", "--allow-empty", "-m", message]);
}

fn run(fixture: &Fixture, arguments: &[&str], stdin: Option<&str>) -> Run {
    fixture.run_env(arguments, stdin, &[NO_NIX])
}

/// A run whose refusal carries its code.
fn refused(fixture: &Fixture, arguments: &[&str]) -> Run {
    fixture.run_graphical_env(arguments, &[NO_NIX])
}

/// `safix run <selection...> -- sh -c <script>`, with `extra` in safix's own
/// environment.
fn shell(fixture: &Fixture, selection: &[&str], script: &str, extra: &[(&str, &str)]) -> Run {
    let mut arguments = vec!["run"];
    arguments.extend_from_slice(selection);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    let mut environment = vec![NO_NIX];
    environment.extend_from_slice(extra);
    fixture.run_env(&arguments, None, &environment)
}

#[test]
fn the_delivered_program_inherits_the_callers_core_limit() {
    let fixture = three();
    let original = harness::confined("sh")
        .args(["-c", "ulimit -S -c"])
        .output()
        .unwrap();
    assert!(original.status.success());
    let child = shell(&fixture, &["--all"], "ulimit -S -c", &[])
        .expect_success("read the command's soft core limit");
    assert_eq!(child.stdout, original.stdout);
}

/// The selection, acknowledging disk-backed staging where the suite runs
/// without a memory-backed mount.
fn staged<'a>(selection: &[&'a str]) -> Vec<&'a str> {
    let mut words = selection.to_vec();
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some() {
        words.push(safix_core::staging::ACKNOWLEDGEMENT);
    }
    words
}

fn stdout(run: &Run) -> String {
    String::from_utf8(run.stdout.clone()).unwrap()
}

#[test]
fn a_scope_delivers_its_entries_and_withholds_the_rest() {
    let fixture = three();
    let delivered = shell(
        &fixture,
        &["--scope", "backend"],
        "printf '%s|%s|%s' \"$API_TOKEN\" \"$DB_PASSWORD\" \"${OTHER_KEY-withheld}\"",
        &[("OTHER_KEY", "inherited-canary")],
    )
    .expect_success("run with a scope");
    assert_eq!(
        stdout(&delivered),
        "token-canary-1|password-canary-2|withheld"
    );
    assert!(!delivered.stderr.contains("token-canary-1"));
}

#[test]
fn only_and_all_select_by_name_and_by_holding() {
    let fixture = three();
    let only = shell(
        &fixture,
        &["--only", "other_key"],
        "printf '%s|%s' \"$OTHER_KEY\" \"${API_TOKEN-withheld}\"",
        &[],
    )
    .expect_success("run --only");
    assert_eq!(stdout(&only), "other-canary-3|withheld");

    let all = shell(
        &fixture,
        &["--all"],
        "printf '%s' \"$OTHER_KEY$API_TOKEN\"",
        &[],
    )
    .expect_success("run --all");
    assert_eq!(stdout(&all), "other-canary-3token-canary-1");
}

#[test]
fn the_identity_is_withheld_unless_asked_for() {
    let fixture = three();
    let script = "printf '%s' \"${SOPS_AGE_KEY_FILE-withheld}\"";
    let withheld = shell(&fixture, &["--only", "api_token"], script, &[])
        .expect_success("run without --inherit-identity");
    assert_eq!(stdout(&withheld), "withheld");

    let inherited = shell(
        &fixture,
        &["--only", "api_token", "--inherit-identity"],
        script,
        &[],
    )
    .expect_success("run with --inherit-identity");
    assert_ne!(stdout(&inherited), "withheld");
}

#[test]
fn the_child_status_is_the_run_status() {
    let fixture = three();
    let failed = shell(&fixture, &["--only", "api_token"], "exit 7", &[]);
    assert_eq!(failed.code, Some(7));

    let signalled = shell(&fixture, &["--only", "api_token"], "kill -TERM $$", &[]);
    assert_eq!(signalled.code, Some(143));

    let missing = refused(
        &fixture,
        &[
            "run",
            "--only",
            "api_token",
            "--",
            "safix-test-no-such-program",
        ],
    );
    assert_eq!(missing.code, Some(127));
    assert_eq!(missing.refusal_code(), "command_unavailable");
}

#[test]
fn a_selection_is_required() {
    let fixture = three();
    let none = refused(&fixture, &["run", "--", "true"]).expect_refusal("no selection");
    assert_eq!(none.refusal_code(), "selection_required");

    let unknown = refused(&fixture, &["run", "--scope", "frontend", "--", "true"])
        .expect_refusal("an undeclared scope");
    assert_eq!(unknown.refusal_code(), "unknown_scope");
    unknown.says("backend");
}

#[test]
fn a_loader_variable_is_refused_before_anything_is_decrypted() {
    let fixture = declared("LD_PRELOAD = { held_by = \"alice\" }");
    run(
        &fixture,
        &["set", "alice", "ld_preload"],
        Some("/tmp/evil.so"),
    )
    .expect_success("set");
    let refused =
        refused(&fixture, &["run", "--all", "--", "true"]).expect_refusal("a loader variable");
    assert_eq!(refused.refusal_code(), "variable_refused");
    refused.says("LD_PRELOAD");
    refused.silent_about("/tmp/evil.so");
}

#[test]
fn a_missing_required_value_is_refused_naming_it() {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }",
    );
    run(
        &fixture,
        &["set", "alice", "api_token"],
        Some("token-canary-1"),
    )
    .expect_success("set");
    let refused = refused(&fixture, &["run", "--scope", "backend", "--", "true"])
        .expect_refusal("an unset required entry");
    assert_eq!(refused.refusal_code(), "value_missing");
    refused.says("db_password");
    assert_eq!(fixture.status(), "", "a refused run changed the repository");
    refused.silent_about("token-canary-1");
}

#[test]
fn an_optional_entry_without_a_value_is_left_out_and_a_default_is_delivered() {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\", required = false }\n\
         DB_PASSWORD = { held_by = \"alice\", default = \"default-canary\" }",
    );
    let delivered = shell(
        &fixture,
        &["--scope", "backend"],
        "printf '%s|%s' \"${API_TOKEN-absent}\" \"$DB_PASSWORD\"",
        &[("API_TOKEN", "inherited-canary")],
    )
    .expect_success("optional and defaulted entries");
    assert_eq!(stdout(&delivered), "absent|default-canary");
}

#[test]
fn a_composed_value_is_built_from_its_references() {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }\n\
         DATABASE_URL = { composed = \"postgres://app:${DB_PASSWORD}@db/app\" }",
    );
    run(&fixture, &["set", "alice", "db_password"], Some("p'w$x")).expect_success("set");
    let delivered = shell(
        &fixture,
        &["--only", "database_url"],
        "printf '%s|%s' \"$DATABASE_URL\" \"${DB_PASSWORD-withheld}\"",
        &[],
    )
    .expect_success("a composed entry");
    assert_eq!(stdout(&delivered), "postgres://app:p'w$x@db/app|withheld");
}

#[test]
fn a_file_shaped_entry_is_staged_read_only_and_removed() {
    let fixture = declared("TLS_KEY = { held_by = \"alice\", as_path = true }");
    run(&fixture, &["set", "alice", "tls_key"], Some("key-canary-4")).expect_success("set");
    let delivered = shell(
        &fixture,
        &staged(&["--only", "tls_key"]),
        "printf '%s|' \"$TLS_KEY\"; cat \"$TLS_KEY\"; printf '|'; stat -c %a \"$TLS_KEY\"",
        &[],
    )
    .expect_success("a file-shaped entry");
    let printed = stdout(&delivered);
    let mut fields = printed.trim_end().split('|');
    let path = fields.next().unwrap().to_owned();
    assert_eq!(fields.next(), Some("key-canary-4"));
    assert_eq!(fields.next(), Some("400"));
    assert!(
        !std::path::Path::new(&path).exists(),
        "{path} outlived the run"
    );
    assert_eq!(fixture.staging_roots(), Vec::<std::path::PathBuf>::new());
}

/// The canary every exposure test delivers.
const CANARY: &str = "CANARY-process-delivery-7f3a";

/// `safix run` started in the background over `script`, returned once the
/// script has printed `ready`.
fn started(fixture: &Fixture, selection: &[&str], script: &str) -> std::process::Child {
    let mut arguments = vec!["run"];
    arguments.extend_from_slice(selection);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    let mut command = fixture.command(&arguments);
    command
        .env("SAFIX_NIX", NO_NIX.1)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready", "the command never started");
    child
}

/// The processes `pid` started.
#[cfg(target_os = "linux")]
fn children_of(pid: u32) -> Vec<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|word| word.parse().ok())
        .collect()
}

fn signal(pid: u32, name: &str) {
    let sent = harness::confined("sh")
        .arg("-c")
        .arg(format!("kill -{name} {pid}"))
        .status()
        .unwrap();
    assert!(sent.success(), "kill -{name} {pid} failed");
}

#[cfg(target_os = "linux")]
fn holds(path: &str, needle: &[u8]) -> bool {
    std::fs::read(path)
        .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
}

/// A repository holding the canary as `api_token` and as the file `tls_key`.
fn canaried() -> Fixture {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\", required = false }\n\
         TLS_KEY = { held_by = \"alice\", as_path = true }",
    );
    run(&fixture, &["set", "alice", "api_token"], Some(CANARY)).expect_success("set");
    run(&fixture, &["set", "alice", "tls_key"], Some(CANARY)).expect_success("set");
    fixture
}

/// Start `run --only <entry>` and scan every argument vector, safix's own
/// environment and the child's environment for `needle`.
///
/// Linux only: every one of those readings is a `/proc` file any process of the
/// same user may read. darwin exposes another process's environment to no
/// unprivileged reader, so the half of the claim that says the canary did reach
/// the child could not be observed there and the rest would pass vacuously.
#[cfg(target_os = "linux")]
fn scan_for(fixture: &Fixture, entry: &str, needle: &[u8]) {
    // The child waits until the scan is over rather than for a fixed time, so a
    // slow scan still reads a child that is running; the minute is a cap that
    // ends a child whose test failed before saying so. The trailing `true` keeps
    // the shell from replacing itself with its last command, which would take
    // the shell's own argument vector out of the scan.
    let scanned = fixture.scratch("scanned");
    let mut safix = started(
        fixture,
        &["--only", entry],
        &format!(
            "echo ready; i=0; while [ ! -e '{}' ] && [ $i -lt 600 ]; do sleep 0.1; \
             i=$((i+1)); done; true",
            scanned.display()
        ),
    );
    let pid = safix.id();
    let children = children_of(pid);
    assert_eq!(children.len(), 1, "run started one child");

    let mut leaked = Vec::new();
    for found in std::fs::read_dir("/proc").unwrap().flatten() {
        let name = found.file_name().to_string_lossy().into_owned();
        if name.parse::<u32>().is_ok() && holds(&format!("/proc/{name}/cmdline"), needle) {
            leaked.push(name);
        }
    }
    let in_safix = holds(&format!("/proc/{pid}/environ"), needle);
    let in_child = holds(&format!("/proc/{}/environ", children[0]), needle);
    std::fs::write(&scanned, "").unwrap();
    let _ = safix.wait();

    assert!(
        leaked.is_empty(),
        "the canary is in the argument vector of {leaked:?}"
    );
    assert!(!in_safix, "the canary is in safix's own environment");
    assert!(
        in_child,
        "the canary never reached the child: the scan proves nothing"
    );
}

// Drill: appending the first delivered value to the child's arguments turns
// this test red on the argument-vector scan.
#[test]
#[cfg(target_os = "linux")]
fn a_canary_reaches_no_argument_vector() {
    let fixture = canaried();
    scan_for(&fixture, "api_token", CANARY.as_bytes());
}

#[test]
#[cfg(target_os = "linux")]
fn a_canary_that_is_not_utf8_reaches_no_argument_vector() {
    let fixture = declared("API_TOKEN = { held_by = \"alice\", encoding = \"hex\" }");
    let mut needle = CANARY.as_bytes().to_vec();
    needle.push(0xff);
    let hex = needle.iter().fold(String::new(), |mut text, byte| {
        let _ = std::fmt::Write::write_fmt(&mut text, format_args!("{byte:02x}"));
        text
    });
    run(&fixture, &["set", "alice", "api_token"], Some(&hex)).expect_success("set");
    scan_for(&fixture, "api_token", &needle);
}

/// Every `NAME=value` of an `env -0` dump.
fn variables(dump: &[u8]) -> std::collections::BTreeSet<Vec<u8>> {
    dump.split(|byte| *byte == 0)
        .filter(|pair| !pair.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

#[test]
fn nothing_else_is_added_to_the_environment() {
    let fixture = three();
    let extra = [NO_NIX, ("SAFIX_TEST_MARKER", "kept")];
    let direct = fixture.command(&[]);
    let mut expected: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os().collect();
    for (name, value) in direct.get_envs() {
        match value {
            Some(value) => {
                expected.insert(name.to_owned(), value.to_owned());
            }
            None => {
                expected.remove(name);
            }
        }
    }
    for (name, value) in extra {
        expected.insert(name.into(), value.into());
    }
    for name in ["DB_PASSWORD", "OTHER_KEY"] {
        expected.remove(std::ffi::OsStr::new(name));
    }
    expected.insert("API_TOKEN".into(), "token-canary-1".into());

    let dumped = fixture
        .run_env(
            &[
                "run",
                "--only",
                "api_token",
                "--inherit-identity",
                "--",
                "env",
                "-0",
            ],
            None,
            &extra,
        )
        .expect_success("run env -0");
    let wanted: std::collections::BTreeSet<Vec<u8>> = expected
        .iter()
        .map(|(name, value)| {
            use std::os::unix::ffi::OsStrExt as _;
            [name.as_bytes(), b"=", value.as_bytes()].concat()
        })
        .collect();
    let got = variables(&dumped.stdout);
    let added: Vec<String> = got
        .difference(&wanted)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect();
    let lost: Vec<String> = wanted
        .difference(&got)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect();
    assert!(
        added.is_empty() && lost.is_empty(),
        "added {added:?}, lost {lost:?}"
    );
}

#[test]
fn a_canary_reaches_no_refusal() {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\", encoding = \"hex\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }",
    );
    run(&fixture, &["set", "alice", "api_token"], Some(CANARY)).expect_success("set");
    let refused = refused(&fixture, &["run", "--only", "api_token", "--", "true"])
        .expect_refusal("a value that is not hex");
    assert_eq!(refused.refusal_code(), "encoding_invalid");
    refused.silent_about(CANARY);
    assert_eq!(refused.stdout, Vec::<u8>::new());
}

// Drill: calling `std::process::exit` with the child's status before the
// delivery is dropped turns this test red on the leftover root.
#[test]
fn no_file_survives_a_killed_child() {
    let fixture = canaried();
    let killed = shell(
        &fixture,
        &staged(&["--only", "tls_key"]),
        "kill -KILL $$",
        &[],
    );
    assert_eq!(killed.code, Some(137));
    assert!(
        fixture.staging_roots().is_empty(),
        "a staged file survived the child"
    );
    assert!(fixture.holds_anywhere(CANARY).is_none());
}

// Drill: deleting the orphan sweep from `Staging::establish` turns this test
// red on the root the killed run left.
#[test]
fn a_killed_runs_root_is_swept_by_the_next() {
    let fixture = canaried();
    let mut safix = started(
        &fixture,
        &staged(&["--only", "tls_key"]),
        // Five minutes: the test kills it, so this is only a bound.
        "echo ready; sleep 300",
    );
    let children = harness::descendants(safix.id());
    signal(safix.id(), "KILL");
    let _ = safix.wait();
    for child in children {
        signal(child, "KILL");
    }
    assert_eq!(
        fixture.staging_roots().len(),
        1,
        "a killed run leaves its root"
    );

    shell(&fixture, &staged(&["--only", "tls_key"]), "true", &[]).expect_success("the next run");
    assert!(
        fixture.staging_roots().is_empty(),
        "the next run left the orphan"
    );
}

#[test]
fn a_termination_reaches_the_child_once() {
    let fixture = canaried();
    let counted = fixture.scratch("terminations");
    let script = format!(
        "trap 'echo TERM >> {out}; exit 3' TERM; echo ready; while :; do sleep 0.1; done",
        out = counted.display()
    );
    let mut safix = started(&fixture, &["--only", "api_token"], &script);
    signal(safix.id(), "TERM");
    let status = safix.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(3),
        "run did not exit with the child's status"
    );
    assert_eq!(std::fs::read_to_string(&counted).unwrap(), "TERM\n");
}

/// A child script counting `signal` into `out` until it has caught one or a
/// minute has passed, and for two seconds after, then exiting 0.
///
/// The minute is how long the signal has to arrive, and it is a cap rather than
/// a pace: a run that never forwards it fails on an empty count instead of
/// hanging. The two seconds after are the window a second delivery would have
/// to land in to be counted.
#[cfg(target_os = "linux")]
fn counting(signal: &str, out: &std::path::Path) -> String {
    format!(
        "trap 'echo {signal} >> {out}; caught=1' {signal}; echo ready; i=0; \
         while [ -z \"$caught\" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; \
         i=0; while [ $i -lt 20 ]; do sleep 0.1; i=$((i+1)); done; true",
        out = out.display()
    )
}

/// Linux only, with its foreground twin below: the run has to lead a session
/// of its own, and the suite starts one through the `setsid` program, which
/// darwin does not ship. Calling `setsid(2)` from the suite itself would need a
/// `pre_exec` hook, which is `unsafe` and refused in this workspace.
#[test]
#[cfg(target_os = "linux")]
fn an_interrupt_without_a_terminal_is_forwarded() {
    let fixture = canaried();
    let counted = fixture.scratch("interrupts");
    let script = counting("INT", &counted);
    let mut command = harness::confined("setsid");
    command.arg("-w");
    let inner = fixture.command(&["run", "--only", "api_token", "--", "sh", "-c", &script]);
    command.arg(inner.get_program()).args(inner.get_args());
    for (name, value) in inner.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command
        .current_dir(inner.get_current_dir().unwrap())
        .env("SAFIX_NIX", NO_NIX.1)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut safix = command.spawn().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(safix.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready");
    signal(safix.id(), "INT");
    let status = safix.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "run did not exit with the child's status"
    );
    assert_eq!(std::fs::read_to_string(&counted).unwrap(), "INT\n");
}

/// `safix run <words...> -- sh -c <script>` as the leader of a session whose
/// controlling terminal is a fresh pty, with the pty's master end.
#[cfg(target_os = "linux")]
fn at_a_terminal(
    fixture: &Fixture,
    words: &[&str],
    script: &str,
) -> (std::process::Child, std::fs::File) {
    use rustix::pty::ptsname;

    let master = harness::terminal_master();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::new(name.to_str().unwrap()))
            .unwrap()
    };
    let mut arguments = vec!["run"];
    arguments.extend_from_slice(words);
    arguments.extend_from_slice(&["--", "sh", "-c", script]);
    let inner = fixture.command(&arguments);
    let mut command = harness::confined("setsid");
    command
        .args(["-w", "-c"])
        .arg(inner.get_program())
        .args(inner.get_args());
    for (variable, value) in inner.get_envs() {
        match value {
            Some(value) => command.env(variable, value),
            None => command.env_remove(variable),
        };
    }
    command
        .current_dir(inner.get_current_dir().unwrap())
        .env("SAFIX_NIX", NO_NIX.1)
        .stdin(Stdio::from(slave()))
        .stdout(Stdio::from(slave()))
        .stderr(Stdio::from(slave()));
    (command.spawn().unwrap(), std::fs::File::from(master))
}

/// What the terminal shows until `needle` appears in it.
#[cfg(target_os = "linux")]
fn read_until(terminal: &mut std::fs::File, needle: &str) -> String {
    use std::io::Read as _;

    let mut seen = Vec::new();
    let mut byte = [0_u8; 1];
    while !String::from_utf8_lossy(&seen).contains(needle) {
        assert_eq!(
            terminal.read(&mut byte).unwrap(),
            1,
            "the terminal closed before showing {needle:?}: {:?}",
            String::from_utf8_lossy(&seen)
        );
        seen.push(byte[0]);
    }
    String::from_utf8(seen).unwrap()
}

/// A run at a terminal whose child counts interrupts, interrupted once from
/// the keyboard.
#[cfg(target_os = "linux")]
fn interrupted_at_a_terminal(words: &[&str]) {
    use std::io::Write as _;

    let fixture = canaried();
    let counted = fixture.scratch("interrupts");
    let script = counting("INT", &counted);
    let (mut safix, mut terminal) = at_a_terminal(&fixture, words, &script);
    read_until(&mut terminal, "ready");
    std::thread::sleep(std::time::Duration::from_millis(300));
    terminal.write_all(b"\x03").unwrap();
    let status = safix.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "run did not exit with the child's status"
    );
    assert_eq!(std::fs::read_to_string(&counted).unwrap(), "INT\n");
}

// A forwarded second interrupt is not observable here: it arrives while the
// terminal's is still pending and the kernel merges the two, so the drill for
// `abort::forward` is `a_foreground_interrupt_is_not_forwarded` in the binary.
#[test]
#[cfg(target_os = "linux")]
fn a_foreground_interrupt_reaches_the_child_once() {
    interrupted_at_a_terminal(&["--only", "api_token"]);
}

/// Masking pipes the child's output and leaves its process group alone, so
/// the terminal's interrupt still reaches it once, directly.
#[test]
#[cfg(target_os = "linux")]
fn a_foreground_interrupt_reaches_a_masked_child_once() {
    interrupted_at_a_terminal(&["--redact", "--only", "api_token"]);
}

/// What was not observed here, said out loud: the linux-only tests above are
/// absent on this platform rather than passing having asserted nothing.
#[cfg(not(target_os = "linux"))]
#[test]
fn the_process_table_and_session_claims_were_not_observed_on_this_platform() {
    eprintln!(
        "the argument-vector and environment scans read /proc, and the interrupt \
         forwarding tests start a session through the setsid program; this platform \
         has neither, so no canary scan and no forwarded interrupt was observed here."
    );
}

/// A repository holding the canary as `api_token`, `db_password` with
/// `redact = false`, and a scope over both declared `redact = true`.
fn masked() -> Fixture {
    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\", redact = false }\n\
         DATABASE_URL = { composed = \"postgres://app:${API_TOKEN}@db/app\" }\n\
         \n\
         [scopes.masked]\n\
         secrets = [\"API_TOKEN\", \"DB_PASSWORD\"]\n\
         redact = true",
    );
    run(&fixture, &["set", "alice", "api_token"], Some(CANARY)).expect_success("set");
    run(
        &fixture,
        &["set", "alice", "db_password"],
        Some("password-canary-2"),
    )
    .expect_success("set");
    fixture
}

/// Each delivered value written to both streams.
const BOTH_STREAMS: &str = "printf 'out:%s|%s\\n' \"$API_TOKEN\" \"${DB_PASSWORD-none}\"; \
     printf 'err:%s\\n' \"$API_TOKEN\" >&2";

// Drill: building the redactor from nothing (an empty `masked`) turns this
// test red on the first assertion.
#[test]
fn redact_masks_a_value_on_both_streams_and_leaves_the_rest() {
    let fixture = three();
    let masked = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "printf 'out:%s|tail\\n' \"$API_TOKEN\"; printf 'err:%s\\n' \"$API_TOKEN\" >&2",
        &[],
    )
    .expect_success("run --redact");
    assert_eq!(stdout(&masked), "out:[REDACTED]|tail\n");
    assert!(
        masked.stderr.contains("err:[REDACTED]\n"),
        "{}",
        masked.stderr
    );
    masked.silent_about("token-canary-1");
}

#[test]
fn a_value_across_the_readers_buffer_boundary_is_masked() {
    let fixture = canaried();
    let masked = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "head -c 8190 /dev/zero | tr '\\0' .; printf '%s!' \"$API_TOKEN\"",
        &[],
    )
    .expect_success("run --redact");
    let mut expected = ".".repeat(8190);
    expected.push_str("[REDACTED]!");
    assert_eq!(stdout(&masked), expected);
}

#[test]
fn encoded_forms_of_a_value_are_masked() {
    let fixture = canaried();
    let masked = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "printf 'b64:'; printf '%s' \"$API_TOKEN\" | base64 -w0; echo; \
         printf 'auth:'; printf 'user:%s' \"$API_TOKEN\" | base64 -w0; echo",
        &[],
    )
    .expect_success("run --redact");
    let shown = stdout(&masked);
    for line in shown.lines() {
        assert!(
            line.contains("[REDACTED]"),
            "{line} was not masked in {shown}"
        );
    }
    assert_eq!(shown.lines().count(), 2, "{shown}");
}

#[test]
fn a_scope_declared_redact_masks_without_the_flag_and_honours_redact_false() {
    let fixture = masked();
    let declared = shell(&fixture, &["--scope", "masked"], BOTH_STREAMS, &[])
        .expect_success("run --scope masked");
    assert_eq!(stdout(&declared), "out:[REDACTED]|password-canary-2\n");
    assert!(
        declared.stderr.contains("err:[REDACTED]\n"),
        "{}",
        declared.stderr
    );

    let forced = shell(
        &fixture,
        &["--redact", "--only", "db_password"],
        BOTH_STREAMS,
        &[],
    )
    .expect_success("redact = false outlives --redact");
    assert_eq!(stdout(&forced), "out:|password-canary-2\n");

    let off = shell(
        &fixture,
        &["--no-redact", "--scope", "masked"],
        BOTH_STREAMS,
        &[],
    )
    .expect_success("run --no-redact");
    assert_eq!(stdout(&off), format!("out:{CANARY}|password-canary-2\n"));

    let unmasked = shell(&fixture, &["--only", "api_token"], BOTH_STREAMS, &[])
        .expect_success("an undeclared run masks nothing");
    assert_eq!(stdout(&unmasked), format!("out:{CANARY}|none\n"));
}

#[test]
fn a_value_a_delivered_one_is_composed_from_is_masked_on_its_own() {
    let fixture = masked();
    let masked = shell(
        &fixture,
        &["--redact", "--only", "database_url"],
        "printf '%s\\n' \"$DATABASE_URL\"; u=\"${DATABASE_URL#postgres://app:}\"; \
         printf 'alone:%s\\n' \"${u%@db/app}\"",
        &[],
    )
    .expect_success("run --redact over a composed value");
    assert_eq!(stdout(&masked), "[REDACTED]\nalone:[REDACTED]\n");
}

#[test]
fn redact_and_no_redact_together_are_a_usage_error() {
    let fixture = three();
    let refused = refused(
        &fixture,
        &[
            "run",
            "--redact",
            "--no-redact",
            "--only",
            "api_token",
            "--",
            "true",
        ],
    );
    assert_eq!(refused.refusal_code(), "usage", "{}", refused.stderr);
}

#[test]
fn a_masked_child_keeps_its_status() {
    let fixture = canaried();
    let exited = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "exit 7",
        &[],
    );
    assert_eq!(exited.code, Some(7));
    let killed = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "kill -KILL $$",
        &[],
    );
    assert_eq!(killed.code, Some(137));
}

#[test]
fn a_termination_reaches_a_masked_child_once() {
    let fixture = canaried();
    let counted = fixture.scratch("terminations");
    let script = format!(
        "trap 'echo TERM >> {out}; exit 3' TERM; echo ready; while :; do sleep 0.1; done",
        out = counted.display()
    );
    let mut safix = started(&fixture, &["--redact", "--only", "api_token"], &script);
    signal(safix.id(), "TERM");
    let status = safix.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(3),
        "run did not exit with the child's status"
    );
    assert_eq!(std::fs::read_to_string(&counted).unwrap(), "TERM\n");
}

// Drill: draining each stream to its end of file instead of to what it held at
// the child's exit turns this test red with thirty ticks.
#[test]
fn a_descendant_holding_the_output_open_does_not_hold_the_run() {
    let fixture = canaried();
    let finished = shell(
        &fixture,
        &["--redact", "--only", "api_token"],
        "(i=0; while [ $i -lt 30 ]; do sleep 2; echo tick || exit; i=$((i+1)); done) & \
         echo done",
        &[],
    )
    .expect_success("run --redact with a background descendant");
    assert_eq!(stdout(&finished), "done\n");
}

// Drill: raising `LIMIT` to 2 MiB turns this test red on the
// started marker.
#[test]
fn values_too_large_to_mask_are_refused_before_the_command_starts() {
    let fixture = declared("BLOB = { held_by = \"alice\" }");
    // Eighty kilobytes whose percent-encodings triple it and whose two base64
    // alphabets differ: about 1.2 MiB of forms.
    let blob = "?>".repeat(40_000);
    run(&fixture, &["set", "alice", "blob"], Some(&blob)).expect_success("set");
    let marker = fixture.scratch("started");
    let refused = refused(
        &fixture,
        &[
            "run",
            "--redact",
            "--only",
            "blob",
            "--",
            "touch",
            marker.to_str().unwrap(),
        ],
    )
    .expect_refusal("too much to mask");
    assert_eq!(refused.refusal_code(), "redaction_too_large");
    assert!(refused.stderr.contains("blob"), "{}", refused.stderr);
    assert!(!marker.exists(), "the command started");
}

/// The claim the documentation makes about interactive commands, observed: a
/// masked command's standard output is a pipe even when safix's is a terminal,
/// and its standard input stays the terminal.
#[test]
#[cfg(target_os = "linux")]
fn a_masked_child_sees_a_pipe_where_safix_has_a_terminal() {
    let fixture = canaried();
    let script = "if [ -t 1 ]; then o=tty; else o=pipe; fi; \
                  if [ -t 0 ]; then i=tty; else i=pipe; fi; echo \"stdout=$o stdin=$i\"";
    for (words, expected) in [
        (&["--only", "api_token"][..], "stdout=tty stdin=tty"),
        (
            &["--redact", "--only", "api_token"][..],
            "stdout=pipe stdin=tty",
        ),
    ] {
        let (mut safix, mut terminal) = at_a_terminal(&fixture, words, script);
        read_until(&mut terminal, expected);
        assert!(safix.wait().unwrap().success());
    }
}

// Drill: prompting through `set --missing`'s whole flow, unfiltered, turns this
// test red on `other_key`'s prompt.
#[test]
#[cfg(target_os = "linux")]
fn set_missing_asks_for_the_selected_entries_without_a_value_then_starts() {
    use std::io::Write as _;

    let fixture = declared(
        "API_TOKEN = { held_by = \"alice\" }\n\
         DB_PASSWORD = { held_by = \"alice\" }\n\
         OTHER_KEY = { held_by = \"alice\" }",
    );
    run(
        &fixture,
        &["set", "alice", "db_password"],
        Some("password-canary-2"),
    )
    .expect_success("set");
    let (mut safix, mut terminal) = at_a_terminal(
        &fixture,
        &[
            "--set-missing",
            "--only",
            "api_token",
            "--only",
            "db_password",
        ],
        "printf 'got %s %s\\n' \"$API_TOKEN\" \"$DB_PASSWORD\"",
    );
    let asked = read_until(&mut terminal, "value: ");
    assert!(asked.contains("api_token"), "{asked}");
    assert!(!asked.contains("other_key"), "{asked}");
    terminal.write_all(b"typed-token-9\n").unwrap();
    read_until(&mut terminal, "again: ");
    terminal.write_all(b"typed-token-9\n").unwrap();
    let shown = read_until(&mut terminal, "got typed-token-9 password-canary-2");
    assert!(!shown.contains("other_key"), "{shown}");
    assert!(safix.wait().unwrap().success());
    let log = fixture.git(&["log", "-1", "--format=%s"]);
    assert_eq!(log.trim(), "chore(safix): set api_token for alice");
}

#[test]
fn set_missing_without_a_terminal_is_refused_before_anything_is_read() {
    let fixture = three();
    let refused = refused(
        &fixture,
        &["run", "--set-missing", "--only", "api_token", "--", "true"],
    )
    .expect_refusal("no terminal");
    assert_eq!(refused.refusal_code(), "missing_needs_terminal");
}

/// The contract `flake.safix.delivery` projects for one stored entry of
/// alice's, with no project, as a flake without a declaration file has.
fn flake_delivery_contract(redact: Option<bool>, redacted_scope: bool) -> serde_json::Value {
    serde_json::json!({
        "project": null,
        "profiles": { "default": { "mail-password": {
            "placement": "mail-password",
            "holders": ["alice"],
            "variable": "MAIL_SECRET",
            "description": "Mail account password",
            "required": true,
            "presence": { "atLeastOne": [], "exactlyOne": [] },
            "default": null,
            "type": null,
            "generate": null,
            "asPath": false,
            "redact": redact,
            "composed": null,
            "encoding": null,
            "extract": null,
        } } },
        "scopes": { "mail": ["mail-password"] },
        "redactedScopes": if redacted_scope { vec!["mail"] } else { Vec::new() },
    })
}

/// A flake's delivery declarations reach `run`: the declared variable, an
/// entry's `redact` either way, and a scope declared `redact`.
// Drill: reading the flake's contract as empty (the stub's default) turns
// this test red on the first run, where `MAIL_SECRET` is unset.
#[test]
fn a_flakes_delivery_declarations_reach_run() {
    let mut fixture = Fixture::new();
    fixture.make_sops_file(harness::ALICE_FILE, &["mail-password"]);
    fixture
        .set("alice", "mail-password", "nix-entry-canary-5")
        .expect_success("set");
    let script = "printf '%s\\n' \"$MAIL_SECRET\"";
    let stdout = |output: &Run| String::from_utf8_lossy(&output.stdout).into_owned();

    fixture.declare_contract(&flake_delivery_contract(Some(true), false));
    let masked = fixture
        .run(&["run", "--only", "mail-password", "--", "sh", "-c", script])
        .expect_success("an entry declared redact");
    assert_eq!(stdout(&masked), "[REDACTED]\n");

    fixture.declare_contract(&flake_delivery_contract(Some(false), true));
    let shown = fixture
        .run(&[
            "run", "--redact", "--scope", "mail", "--", "sh", "-c", script,
        ])
        .expect_success("an entry declared visible");
    assert_eq!(stdout(&shown), "nix-entry-canary-5\n");

    fixture.declare_contract(&flake_delivery_contract(None, true));
    let scoped = fixture
        .run(&["run", "--scope", "mail", "--", "sh", "-c", script])
        .expect_success("a scope declared redact");
    assert_eq!(stdout(&scoped), "[REDACTED]\n");
}
