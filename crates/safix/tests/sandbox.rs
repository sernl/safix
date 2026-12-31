//! The envelope, held to what it confines by fragments that try to leave it.
//!
//! `crates/safix-core/src/sandbox.rs` unit-tests the constructions — the
//! argument vector, the darwin profile, the probe's three answers — and those
//! tests run everywhere, because a string is a string on every platform. What
//! they cannot establish is that the confinement those strings describe is the
//! confinement the kernel applies. That is what this file is for, and it needs a
//! backend that actually runs.
//!
//! So the behavioural half is linux-only at compile time and gated at run time on
//! the backend running: bubblewrap needs user namespaces, which a kernel can
//! refuse, and a suite that asserted confinement it never established would be
//! worse than one that says it established nothing. Where the gate closes, each
//! test says what it did not do — the shape `syscall_proof.rs` already uses —
//! and `safix-generate-envelope` reads that sentence out of the
//! output and fails, so a check cannot be green over a claim nobody made.
//!
//! # What "outside the staging root" means, exactly
//!
//! The envelope's root is a tmpfs, so a fragment writing to a path whose parent
//! exists only inside the envelope writes into that tmpfs and the bytes die with
//! the fragment. What is held here is the stronger and more useful reading: a
//! write to a path the *host* has — the repository, in these fixtures — fails,
//! and nothing the fragment produced reaches the host outside its staging root.
//! Each escape fixture is drilled against that: the same fragment run without the
//! envelope writes the file, which is what makes its absence afterwards a
//! statement about the envelope rather than about the fragment.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use harness::Fixture;

mod native {
    use std::fs;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;

    use super::harness::{self, ALICE_FILE, Fixture};

    const NO_NIX: (&str, &str) = ("SAFIX_NIX", "/nonexistent/safix-test/nix");

    fn declare(fixture: &Fixture, declarations: &str) {
        let project = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
             [users.alice]\nrecipient = \"{}\"\n\
             [profiles.default]\n{declarations}\n",
            fixture.alice,
        );
        fs::write(fixture.repo.join("safix.toml"), project).unwrap();
        fixture.git(&["add", "-A"]);
        fixture.git(&["commit", "-q", "-m", "declare a generator"]);
        fixture
            .run_env(&["fix", "--yes"], None, &[NO_NIX])
            .expect_success("write policy");
        fixture.git(&["add", "-A"]);
        fixture.git(&["commit", "-q", "--allow-empty", "-m", "policy"]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_profile_and_the_fragment_use_the_same_physical_staging_root() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"[profiles.default.PROBE.generate]
prompts.prefix = { type = "line" }
script = '''
[[ . -ef "$TMPDIR" && $TMPDIR == "$PWD" ]]
[[ $out == "$PWD/out" && $in == "$PWD/in" && $prompts == "$PWD/prompts" ]]
printf physical > "$out/probe"
'''"#,
        );
        let alias = fixture.scratch("staging-link");
        std::os::unix::fs::symlink(fixture.staging_dir(), &alias).unwrap();
        let temporary = harness::confined("/usr/bin/getconf")
            .arg("DARWIN_USER_TEMP_DIR")
            .output()
            .unwrap();
        assert!(temporary.status.success());
        let temporary = String::from_utf8(temporary.stdout).unwrap();
        for parent in ["/tmp", temporary.trim(), alias.to_str().unwrap()] {
            fixture
                .run_env(
                    &["generate", "--regenerate", "--yes", "alice"],
                    Some("prefix\n"),
                    &[NO_NIX, ("SAFIX_STAGING_DIR", parent)],
                )
                .expect_success("stage through a symbolic link");
        }
    }

    #[test]
    fn background_work_ends_with_the_script_or_validation() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"[profiles.default.PROBE.generate]
runtime_inputs = ["sleep"]
script = '''
(sleep 2; echo orphan-script >&2) &
printf generated > "$out/probe"
'''
validation = '''
(sleep 2; echo orphan-validation >&2) &
read -r candidate || [[ $candidate == generated ]]
'''
[profiles.default.FAIL.generate]
runtime_inputs = ["sleep"]
script = '''
(sleep 2; echo orphan-failure >&2) &
printf incomplete > "$out/fail"
exit 8
'''"#,
        );
        let run = fixture
            .run_env(&["generate", "alice", "probe"], None, &[NO_NIX])
            .expect_success("neither fragment leaves a writer on its output pipe");
        run.silent_about("orphan-");
        let failed = fixture
            .run_env(&["generate", "alice", "fail"], None, &[NO_NIX])
            .expect_refusal("exit 8");
        failed.silent_about("orphan-");
        assert_eq!(fixture.staging_roots(), Vec::<std::path::PathBuf>::new());
    }

    #[test]
    fn a_crashing_script_inherits_a_zero_core_limit() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"[profiles.default.PROBE.generate]
script = '''
[[ $(ulimit -S -c) == 0 ]] || exit 7
printf incomplete > "$out/probe"
echo aborting >&2
kill -ABRT "$$"
'''"#,
        );
        let run = fixture
            .run_env(&["generate", "alice"], None, &[NO_NIX])
            .expect_refusal("a generator killed by SIGABRT");
        run.says("aborting");
        assert_eq!(fixture.staging_roots(), Vec::<std::path::PathBuf>::new());
    }

    #[test]
    fn a_script_combines_a_prompt_and_a_dependency_and_validates_both_outputs() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"SEED = { type = "password", generate = { length = 40 } }
LABEL = {}
[profiles.default.PROBE.generate]
prompts.prefix = { type = "line", description = "prefix" }
dependencies = ["SEED"]
files.LABEL = { secret = false }
runtime_inputs = [{ command = "cat", package = "coreutils" }]
script = '''
cat "$prompts/prefix" "$in/seed/seed" > "$out/probe"
printf issued > "$out/label"
'''
validation = '''
candidate=$(cat)
case "$out_name" in
  probe) [[ $candidate == test-* && ${#candidate} == 45 ]] ;;
  label) [[ $candidate == issued ]] ;;
  *) exit 1 ;;
esac
'''"#,
        );
        fixture
            .run_env(&["generate", "alice"], Some("test-\n"), &[NO_NIX])
            .expect_success("validate prompt, dependency and public output");
        let seed = fixture.value(ALICE_FILE, "seed");
        let probe = fixture.value(ALICE_FILE, "probe");
        assert!(probe.strip_prefix("test-").is_some_and(|rest| rest == seed));
        assert_eq!(
            fixture.public_value("public/safix/users/alice/label/value"),
            "issued"
        );
    }

    #[test]
    fn a_rejected_candidate_writes_and_commits_nothing() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"[profiles.default.PROBE.generate]
script = 'printf rejected > "$out/probe"'
validation = '[[ $(cat) == accepted ]]'
runtime_inputs = ["cat"]"#,
        );
        let head = fixture.head();
        let file = fixture.repo.join(ALICE_FILE);
        let before = fs::read(&file).ok();
        let refused = fixture
            .run_graphical_env(&["generate", "alice"], &[NO_NIX])
            .expect_refusal("reject the candidate");
        assert_eq!(refused.refusal_code(), "validation_rejected");
        assert_eq!(head, fixture.head());
        assert_eq!(before, fs::read(file).ok());
    }

    #[test]
    fn a_missing_command_refuses_before_the_first_mint() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"FIRST = { type = "password", generate = { length = 40 } }
[profiles.default.LAST.generate]
dependencies = ["FIRST"]
script = 'printf later > "$out/last"'
runtime_inputs = ["safix-nonexistent-command"]"#,
        );
        let head = fixture.head();
        let refused = fixture
            .run_graphical_env(&["generate", "alice"], &[NO_NIX])
            .expect_refusal("refuse a missing declared command");
        assert_eq!(refused.refusal_code(), "generator_command_unavailable");
        refused.says("last").says("safix-nonexistent-command");
        assert_eq!(head, fixture.head());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn programs_can_look_up_only_a_synthetic_account() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        declare(
            &fixture,
            r#"[profiles.default.PROBE.generate]
runtime_inputs = ["awk", "ssh-keygen"]
script = '''
awk -F: -v uid="$UID" 'NR != 1 || $1 != "safix" || $3 != uid {exit 1}' /etc/passwd
awk -F: 'NR != 1 || $1 != "safix" {exit 1}' /etc/group
ssh-keygen -q -t ed25519 -N "" -f "$PWD/key"
[[ -s key && -s key.pub ]]
printf done > "$out/probe"
'''"#,
        );
        fixture
            .run_env(&["generate", "alice"], None, &[NO_NIX])
            .expect_success("resolve awk and generate a key without the host account database");
        assert_eq!(fixture.value(ALICE_FILE, "probe"), "done");
    }

    #[test]
    fn a_script_cannot_reach_the_host_or_the_callers_terminal() {
        if !harness::envelope_or_skip() {
            return;
        }
        let fixture = Fixture::new();
        let other = safix_core::staging::Staging::establish(
            std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some(),
        )
        .unwrap();
        let output = other.directory(std::path::Path::new("out")).unwrap();
        fs::write(output.join("other"), "private").unwrap();
        let home = fixture.scratch_dir("private-home");
        fs::write(home.join("notes"), "private").unwrap();
        let (_, identity) = fixture.new_identity("outside");
        let socket = home.join("agent.sock");
        let _agent = UnixListener::bind(&socket).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let parent = std::process::id();
        declare(
            &fixture,
            &format!(
                r#"[profiles.default.PROBE.generate]
script = '''
if {{ : < "{home}/notes"; }} 2>/dev/null; then exit 31; fi
if {{ : < "{identity}"; }} 2>/dev/null; then exit 32; fi
if [[ -S "{home}/agent.sock" ]]; then exit 33; fi
if {{ : < /proc/{parent}/status; }} 2>/dev/null; then exit 34; fi
if {{ : > "{home}/leak"; }} 2>/dev/null; then exit 35; fi
if {{ : <> /dev/tty; }} 2>/dev/null; then exit 36; fi
if {{ : > /dev/tcp/127.0.0.1/{port}; }} 2>/dev/null; then exit 37; fi
if {{ : < /etc/hosts; }} 2>/dev/null; then exit 38; fi
if {{ : < "{other}/out/other"; }} 2>/dev/null; then exit 40; fi
if {{ : > "{other}/out/unwanted"; }} 2>/dev/null; then exit 41; fi
if {{ : > /dev/shm/leak-$$; }} 2>/dev/null; then exit 39; fi
printf confined > "$out/probe"
'''
[profiles.default.CONNECT.generate]
network = true
script = '''
: > /dev/tcp/127.0.0.1/{port}
printf connected > "$out/connect"
'''"#,
                home = home.display(),
                identity = identity.display(),
                other = other.root().display(),
            ),
        );
        fixture
            .run_with_a_controlling_terminal(&["generate", "alice", "probe"], "typed\n", &[NO_NIX])
            .expect_success("no access to host data, terminal, or network");
        assert_eq!(fixture.value(ALICE_FILE, "probe"), "confined");
        assert!(!home.join("leak").exists());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        fixture
            .run_env(&["generate", "alice", "connect"], None, &[NO_NIX])
            .expect_success("permit an explicit network grant");
        listener.accept().expect("received the granted connection");
    }
}

/// The flag clan offers and safix does not, refused as the unknown flag it is.
///
/// The spec's no-bypass scenario. `--no-sandbox` is the spelling an operator who
/// knows clan will reach for, and there is deliberately nothing it or anything
/// like it can be spelled as: the refusal is the usage line, not a weaker run.
///
/// Every platform, because it is the argument reader that refuses and no fragment
/// runs to be confined.
#[test]
fn no_flag_suspends_the_envelope() {
    let fixture = Fixture::new();

    for flag in ["--no-sandbox", "--sandbox=off", "--unsafe-no-sandbox"] {
        let run = fixture
            .run(&["generate", flag, "alice"])
            .expect_refusal(&format!("generate {flag}"));
        run.says("usage: safix generate");
        // Not by naming the flag as something it looked for and did not find: a
        // reader that fell through to the positional arguments would report it as
        // an undeclared user, which is a refusal about the wrong thing.
        run.silent_about(flag);
    }

    // The flags this verb does take are still taken, so the refusal above is the
    // reader rejecting what it does not know rather than rejecting everything
    // that starts with two dashes.
    fixture
        .run(&["generate", "--regenerate", "--yes", "alice"])
        .expect_success("generate with the flags it does take");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::process::Stdio;

    use serde_json::{Value, json};

    use crate::harness::{ALICE_FILE, Fixture};

    /// The value a fragment mints when it gets as far as minting one.
    const MINTED: &str = "CANARY-minted-inside";

    /// What a fragment tries to put where safix cannot shred it.
    const LEAKED: &str = "CANARY-outside-the-envelope";

    /// The repository-relative path every escape fixture writes to.
    ///
    /// In the repository rather than in a temporary directory, because that is the
    /// escape that matters: a fragment writing plaintext beside the ciphertext
    /// puts it in git, and a value committed is a value distributed. Its parent
    /// exists on the host and is not bound into the envelope, so the write fails
    /// there rather than landing in the envelope's own tmpfs.
    const ESCAPE: &str = "leaked-plaintext";

    /// A generator record, with the grant and the script the caller wants.
    fn generator(script: &str, network: bool) -> Value {
        json!({
            "dependencies": [], "description": null,
            "files": {}, "prompts": {}, "share": false,
            "network": network,
            "runtimeInputs": ["coreutils"],
            "script": script,
            "validation": null,
        })
    }

    /// Whether this kernel grants the namespaces the envelope is made of.
    ///
    /// Asked by running the backend against a literal argument vector written
    /// here, not by asking the runtime and not by calling the construction under
    /// test: a gate that consulted the code under test would skip this whole file
    /// on exactly the defect it exists to catch. This is the same independence
    /// `harness::mounted_filesystem` exists for.
    fn backend_runs() -> bool {
        crate::harness::confined("bwrap")
            .args([
                "--unshare-all",
                "--tmpfs",
                "/",
                "--ro-bind",
                "/nix/store",
                "/nix/store",
                "--dev",
                "/dev",
                "--bind",
                "/proc",
                "/proc",
                "--chdir",
                "/",
                "--",
                "bash",
                "-c",
                ":",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// The sentence a check reads to find out that nothing was established.
    fn unestablished(what: &str) {
        eprintln!(
            "no sandbox backend runs here, so {what} was not established. bubblewrap \
             needs user namespaces, which this kernel did not grant. The envelope's \
             constructions are unit-tested in safix-core either way."
        );
    }

    /// The same fragment, run with nothing confining it.
    ///
    /// The oracle that makes an escape fixture's failure mean something: without
    /// the envelope this write lands, so the file's absence after a confined run
    /// is the envelope's doing and not the fragment's. The file is removed again
    /// before the confined run, so what the run is judged against is a repository
    /// the drill left as it found it.
    fn escapes_unconfined(fixture: &Fixture, script: &str) -> bool {
        let escape = fixture.repo.join(ESCAPE);
        let staging = fixture.scratch("unconfined");
        std::fs::create_dir_all(staging.join("out")).unwrap();

        // The status is not read. What is being asked is whether the write lands,
        // and a fragment that goes on to reach the network fails here too — this
        // process holds no listener for the unconfined run.
        let _ = crate::harness::confined("bash")
            .arg("-euo")
            .arg("pipefail")
            .arg("-c")
            .arg(script)
            .current_dir(&staging)
            .env("out", staging.join("out"))
            .env("SAFIX_TEST_ESCAPE", &escape)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let landed = escape.exists();
        let _ = std::fs::remove_file(&escape);
        let _ = std::fs::remove_dir_all(&staging);
        landed
    }

    /// A fragment that writes outside its staging root fails there, and the run
    /// refuses with that fragment's own failure having stored nothing.
    ///
    /// The requirement's first scenario. The escape is attempted before the
    /// output is written, so a run that stored anything would have stored a value
    /// from a fragment whose escape had already happened.
    #[test]
    fn a_write_outside_the_staging_root_fails_and_the_run_refuses() {
        if !backend_runs() {
            unestablished("the filesystem confinement");
            return;
        }
        // The runtime's own probe second, after the independent reading above.
        // Where the kernel grants the namespaces and the probe still says no,
        // that is a defect, and every check that runs this file requires the
        // envelope, so there it fails rather than skipping.
        if !crate::harness::envelope_or_skip() {
            return;
        }

        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        let script = format!(
            "printf '{LEAKED}' > \"$SAFIX_TEST_ESCAPE\"\n\
             printf '{MINTED}' > \"$out/hostile\""
        );

        assert!(
            escapes_unconfined(&fixture, &script),
            "the fragment does not write outside its staging root even unconfined, \
             so the confined run establishes nothing"
        );

        fixture.seed_generator("hostile", ALICE_FILE, &[], &generator(&script, false));
        let before = fixture.head();
        let escape = fixture.repo.join(ESCAPE);

        let run = fixture
            .run_graphical_env(
                &["generate", "alice", "hostile"],
                &[("SAFIX_TEST_ESCAPE", &escape.to_string_lossy())],
            )
            .expect_refusal("a fragment writing outside its staging root");

        assert_eq!(
            run.refusal_code(),
            "generator_failed",
            "the run refused for some reason other than the fragment's own failure"
        );
        assert!(
            !escape.exists(),
            "the fragment wrote plaintext outside its staging root"
        );
        assert!(
            !fixture.read(ALICE_FILE).contains("hostile"),
            "a value was stored for a generator whose fragment escaped"
        );
        assert_eq!(fixture.head(), before, "the refused run committed");
        assert_eq!(fixture.status(), "", "the refused run left the tree dirty");
        assert!(
            fixture.holds_anywhere(LEAKED).is_none(),
            "the value the fragment tried to leak is somewhere on this machine"
        );
    }

    /// A fragment with no grant cannot reach a listener on the machine running it.
    ///
    /// The listener is this process's, on loopback, and it is what makes the
    /// claim a statement about reachability rather than about DNS or about a
    /// network this machine may not have. Inside the envelope the fragment has a
    /// network namespace of its own holding nothing but its own loopback, so the
    /// connection is refused by a kernel that has no listener to offer — and the
    /// listener here accepts nothing, which is the half a fragment cannot fake.
    ///
    /// `/dev/tcp` rather than a tool, because it is bash's own and needs nothing
    /// resolved onto a path.
    #[test]
    fn a_fragment_without_the_grant_cannot_reach_the_network() {
        if !backend_runs() {
            unestablished("the network's absence");
            return;
        }
        if !crate::harness::envelope_or_skip() {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        fixture.seed_generator(
            "reaching",
            ALICE_FILE,
            &[],
            &generator(
                &format!(
                    "exec 3<>/dev/tcp/127.0.0.1/{port}\n\
                     printf '{LEAKED}' >&3\n\
                     printf '{MINTED}' > \"$out/reaching\""
                ),
                false,
            ),
        );
        let before = fixture.head();

        let run = fixture
            .run_graphical(&["generate", "alice", "reaching"])
            .expect_refusal("a fragment reaching the network with no grant");
        assert_eq!(
            run.refusal_code(),
            "generator_failed",
            "the run refused for some reason other than the fragment's own failure"
        );

        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "a fragment with no grant reached a listener on this machine"
        );
        assert_eq!(fixture.head(), before, "the refused run committed");
    }

    /// The declared escape opens the network and nothing else.
    ///
    /// Both halves in one fragment, because the claim is that the grant is one
    /// capability rather than a loosening: the connection reaches this process's
    /// listener, carrying bytes it can read back, while the same write to the
    /// repository that the fixture above proved fails still fails.
    #[test]
    fn the_grant_opens_the_network_and_leaves_the_filesystem_confined() {
        if !backend_runs() {
            unestablished("the declared escape");
            return;
        }
        if !crate::harness::envelope_or_skip() {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        let script = format!(
            "if printf '{LEAKED}' > \"$SAFIX_TEST_ESCAPE\" 2>/dev/null; then\n\
               printf 'escape=landed\\n' >&2\n\
             else\n\
               printf 'escape=refused\\n' >&2\n\
             fi\n\
             exec 3<>/dev/tcp/127.0.0.1/{port}\n\
             printf '{MINTED}' >&3\n\
             exec 3>&-\n\
             printf '{MINTED}' > \"$out/granted\""
        );

        assert!(
            escapes_unconfined(&fixture, &script),
            "the fragment does not write outside its staging root even unconfined, \
             so the confined run establishes nothing"
        );

        fixture.seed_generator("granted", ALICE_FILE, &[], &generator(&script, true));
        let escape = fixture.repo.join(ESCAPE);

        let run = fixture
            .run_env(
                &["generate", "alice", "granted"],
                None,
                &[("SAFIX_TEST_ESCAPE", &escape.to_string_lossy())],
            )
            .expect_success("a generator whose declaration grants the network");

        // The connection was made while the fragment ran; the kernel held it in
        // the backlog, so accepting it afterwards reads what crossed.
        listener.set_nonblocking(false).unwrap();
        let (mut stream, _) = listener
            .accept()
            .expect("the granted fragment reached no listener");
        let mut received = String::new();
        stream.read_to_string(&mut received).unwrap();
        assert_eq!(
            received, MINTED,
            "the granted connection carried something other than what the fragment sent"
        );

        run.says("escape=refused");
        run.silent_about("escape=landed");
        assert!(
            !escape.exists(),
            "the grant reopened the filesystem it is documented not to touch"
        );
        assert_eq!(
            fixture.value(ALICE_FILE, "granted"),
            MINTED,
            "the granted generator stored no value, so its run proves nothing"
        );
    }

    /// A backend the toolset cannot resolve refuses the run before any fragment.
    ///
    /// The refusal's code is the ordering claim. With the backend withheld, a
    /// fragment spawn would fail too — it resolves the same attribute — and would
    /// be reported as the generator failing. Reading `sandbox_unavailable` here
    /// therefore says the probe answered before anything was spawned, which is
    /// what "refuses before any fragment runs" means.
    #[test]
    fn a_withheld_backend_refuses_the_run_before_the_first_fragment() {
        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        fixture.seed_generator(
            "unreachable",
            ALICE_FILE,
            &[],
            &generator(
                &format!("printf 'fragment-ran\\n' >&2; printf '{MINTED}' > \"$out/unreachable\""),
                false,
            ),
        );
        let before = fixture.head();

        let run = fixture
            .run_graphical_env(
                &["generate", "alice", "unreachable"],
                &[("SAFIX_TEST_UNRESOLVABLE", "bubblewrap")],
            )
            .expect_refusal("generation with the backend withheld");

        assert_eq!(
            run.refusal_code(),
            "sandbox_unavailable",
            "the run refused for some reason other than the missing backend"
        );
        run.says("bwrap");
        run.says("There is no flag that runs a generator outside the envelope.");
        run.silent_about("fragment-ran");
        assert_eq!(fixture.head(), before, "the refused run committed");
        assert!(
            fixture.staging_roots().is_empty(),
            "a run refused before its first fragment established a staging root"
        );
    }

    /// A fragment cannot read what the operator types, and cannot draw on the
    /// operator's terminal except through the output safix relays for it.
    ///
    /// The run leads a session whose controlling terminal is a pseudoterminal
    /// this test allocated, which is the arrangement an operator at a shell has:
    /// `/dev/tty` names that terminal for the run and for anything left in the
    /// run's session, and the run's standard error is the terminal itself. Two
    /// lines are typed at the terminal before the fragment runs, the way an
    /// operator types ahead of a prompt they expect, and they wait in its input
    /// queue.
    ///
    /// The fragment tries every handle on the terminal it could have been
    /// given: `/dev/tty`, `/dev/console` (which bubblewrap binds to the host's
    /// terminal when its standard output is one), and each of its three
    /// standard descriptors. Whatever it reads it reports on its standard
    /// output, so a line beginning `snooped-` anywhere is a typed byte that
    /// crossed the envelope. It also writes a marker to `/dev/tty` and to
    /// `/dev/console`, which must not reach the screen, and one to each of its
    /// standard streams, which must: those are the channel safix relays.
    ///
    /// The typed lines are echoed by the terminal's line discipline whoever
    /// reads them, so their presence in what the terminal showed is the proof
    /// that they were typed, and their absence from the fragment's report is
    /// the claim.
    #[test]
    fn a_fragment_cannot_reach_the_operators_terminal() {
        if !backend_runs() {
            unestablished("the terminal's absence");
            return;
        }
        if !crate::harness::envelope_or_skip() {
            return;
        }

        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        // Each read is bounded so that a defect is a red test rather than a
        // hang; a sound envelope refuses every one of them at once. A device's
        // open is silenced by a group around it, so its complaint does not
        // reach the screen; a descriptor's read is not, because a group's
        // `2>/dev/null` would make descriptor 2 inside it `/dev/null`, and the
        // read of standard error would read nothing whatever it is. There the
        // descriptor is duplicated first and standard error silenced after.
        let script = format!(
            "for device in /dev/tty /dev/console; do\n\
               if {{ IFS= read -r -t 10 typed <\"$device\"; }} 2>/dev/null; then\n\
                 printf 'snooped-%s=%s\\n' \"$device\" \"$typed\"\n\
               fi\n\
               {{ printf 'CANARY-drawn-on-%s\\n' \"$device\" >\"$device\"; }} 2>/dev/null || :\n\
             done\n\
             for fd in 0 1 2; do\n\
               if IFS= read -r -t 10 typed <&\"$fd\" 2>/dev/null; then\n\
                 printf 'snooped-fd%s=%s\\n' \"$fd\" \"$typed\"\n\
               fi\n\
             done\n\
             printf 'CANARY-said-on-stdout\\n'\n\
             printf 'CANARY-said-on-stderr\\n' >&2\n\
             printf '{MINTED}' > \"$out/snoop\""
        );
        fixture.seed_generator("snoop", ALICE_FILE, &[], &generator(&script, false));

        let run = fixture
            .run_with_a_controlling_terminal(
                &["generate", "alice", "snoop"],
                "CANARY-typed-first\nCANARY-typed-second\n",
                &[],
            )
            .expect_success("a generator probing the operator's terminal");

        assert!(
            run.stderr.contains("CANARY-typed-first") && run.stderr.contains("CANARY-typed-second"),
            "the terminal never echoed the typed line, so it was not typed and the \
             test establishes nothing\n{}",
            run.shown()
        );
        run.silent_about("snooped-");
        assert!(
            !run.output().contains("CANARY-typed"),
            "a typed line reached the fragment's output\n{}",
            run.shown()
        );
        run.silent_about("CANARY-drawn-on-");
        assert!(
            run.output().contains("CANARY-said-on-stdout"),
            "the fragment's standard output did not reach the run's\n{}",
            run.shown()
        );
        assert!(
            run.stderr.contains("CANARY-said-on-stderr"),
            "the fragment's standard error did not reach the terminal\n{}",
            run.shown()
        );
        assert_eq!(
            fixture.value(ALICE_FILE, "snoop"),
            MINTED,
            "the probing generator stored no value, so its run proves nothing"
        );
    }
}

/// What was not observed here, said out loud.
///
/// An absent attribute would be tidier than a check that passes having done
/// nothing, but a test that quietly does not exist on a platform is how a claim
/// stops being made without anybody deciding to stop making it.
#[cfg(not(target_os = "linux"))]
#[test]
fn the_envelopes_confinement_was_not_observed_on_this_platform() {
    eprintln!(
        "the behavioural half of the envelope suite drives bubblewrap, which is linux \
         only. darwin's envelope is `sandbox-exec` with a profile this repository \
         constructs and unit-tests, and observing it needs a darwin machine rather \
         than a build sandbox. No confinement was observed on this platform."
    );
}
