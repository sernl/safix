//! A throwaway repository, throwaway keys, and the built binary driven against
//! them.
//!
//! Every claim this suite makes is made against the tools that will run at an
//! operator's terminal: the real sops, the real age, the real git. Only `nix` is
//! stubbed, and the stub asserts what it was asked for — see
//! `tests/support/nix-stub.rs`. Standing a stub in for sops is what would let a
//! check stay green over a command calling something the tree no longer
//! contains, and is not done.
//!
//! Every key here is minted inside the fixture's own scratch directory, every
//! user name is a fixture name, and no recipient, ciphertext or value from
//! anywhere else appears in this file or in anything it writes.
//!
//! # Where the plaintext goes
//!
//! Values reach disk here — a fixture value, a canary, an age identity — so the
//! scratch directory is a mode-700 directory on tmpfs, verified as tmpfs at
//! runtime rather than assumed, and removed on every exit path. `/tmp` on the
//! machines this runs on is disk-backed, which is why this is enforced rather
//! than preferred. A platform with no tmpfs refuses unless
//! `SAFIX_TEST_DISK_STAGING` says the caller accepts disk-backed staging.
//!
//! The drills that exercise the disk-staging refusal are the one exception, and
//! they are deliberate: a run under `--allow-disk-staging` has to stage
//! somewhere the kernel calls disk-backed or it is not the drill. That directory
//! is [`Fixture::disk_staging_dir`], made per fixture and removed on drop, so
//! the acknowledged run's plaintext is neither in a directory the rest of the
//! machine shares nor left behind.
//!
//! # Why some runs go through `setsid`
//!
//! A generator's prompt and a confirmation are read from `/dev/tty` when it opens
//! and from standard input when it does not. A build sandbox has no controlling
//! terminal, so the stdin branch is what the checks exercise; a developer's
//! terminal has one, so a run whose answers arrive on standard input is detached
//! into its own session first. Runs that are meant to block — the interrupted
//! ones — are not detached, because the signal has to reach the process itself.
//!
//! `set` is no longer among them and is worth stating separately: it chooses its
//! source by asking whether *standard input* is a terminal, so a run fed by a pipe
//! takes the stream source whatever terminal the machine has. Reaching its prompt
//! path therefore takes a real terminal on standard input, which is
//! [`Fixture::set_on_a_terminal`].

// A test's failure is the point, so the panicking constructions the workspace
// denies are what an assertion here is made of. This is `clippy.toml`'s
// `allow-unwrap-in-tests` reasoning, spelled at the target level because that
// setting reaches `#[test]` functions and not the helpers they call.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::missing_panics_doc
)]

pub mod stubbed;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

/// alice's own file: the audience is one person, and the creation rule grants
/// her alone.
pub const ALICE_FILE: &str = "secrets/safix/users/alice/secrets.yaml";

/// `^D`, the character a terminal in canonical mode reads as the end of input.
///
/// The default `VEOF`, which is what a person presses and therefore what a
/// pseudoterminal-driven run sends. Not a value this suite chose: it is the
/// terminal discipline's own, and a run reading past the lines it was given has to
/// see the end rather than block.
const END_OF_INPUT: u8 = 0x04;

/// The file the pair shares, in the audience directory named for both in sorted
/// order.
pub const SHARED_FILE: &str = "secrets/safix/shared/alice,bob/secrets.yaml";

/// Feed an actual command's output to the native resolver and removal editor.
pub fn remove_written(text: &str, name: &str, other: &str, extra: &str) {
    let Ok(source) = std::env::var("SAFIX_TEST_FLAKE") else {
        return;
    };
    let f = Fixture::new();
    f.commit_as(other, "bob@example.com");
    f.write("written.nix", text);
    f.write(
        "flake.nix",
        &format!(
            r#"{{
  inputs.safix.url = "path:{source}";
  outputs = {{ self, safix }}: {{
    safix.lib = safix.lib.mkVault {{
      root = self;
      modules = [ ./written.nix {{ flake.safix = {{ {extra} }}; }} ];
    }};
  }};
}}"#
        ),
    );
    f.git(&["add", "--force", "flake.nix", "written.nix"]);
    f.git(&["commit", "-qm", "declare"]);
    assert!(
        confined("nix")
            .current_dir(&f.repo)
            .args(["flake", "lock"])
            .status()
            .expect("lock")
            .success()
    );
    f.git(&["add", "flake.lock"]);
    f.git(&["commit", "-qm", "lock"]);
    f.run_env(
        &["removeuser", name, "--successor", other, "--yes"],
        // Migrated SSH recipients require a separate lockout confirmation.
        Some("yes\n"),
        &[("SAFIX_NIX", "nix"), ("USER", other)],
    )
    .expect_success("remove from generated declaration");
    assert!(!f.read("written.nix").contains(&format!("users.{name} =")));
    assert!(!f.read("written.nix").contains(&format!("\"{name}\"")));
    assert_eq!(f.git(&["status", "--porcelain"]), "");
}

/// The built binary under test.
pub fn safix() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_BINARY", env!("CARGO_BIN_EXE_safix")))
        .as_str()
}

/// The evaluator the suite answers with.
pub fn nix_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_NIX_STUB", env!("CARGO_BIN_EXE_safix-nix-stub")))
        .as_str()
}

/// The shim the residue and drill checks put in the runtime's way.
pub fn shim() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_SHIM", env!("CARGO_BIN_EXE_safix-test-shim")))
        .as_str()
}

/// The service-account token every 1password run in this suite carries.
///
/// Plainly not a credential: no real token has this shape, and
/// [`refuse_a_real_onepassword`] asserts that this exact string is what the
/// child was given, so a run that inherited the operator's own token from their
/// shell is refused before a process is spawned.
pub const OP_FIXTURE_TOKEN: &str = "ops-fixture-not-a-real-token";

/// The git the commit-ordering drills point safix at, to refuse one root's
/// `commit` invocation on purpose. See `tests/support/git-shim.rs`.
pub fn git_shim() -> &'static str {
    static PATH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        located("SAFIX_TEST_GIT_SHIM", env!("CARGO_BIN_EXE_safix-git-shim"))
    });
    PATH.as_str()
}

/// The card surface the enrollment tests are driven against.
///
/// One binary with four roles. Nothing in this suite runs the real `ykman`, the
/// real age plugin or a real password store, and that is a safety property rather
/// than a convenience: see the head of `tests/support/card-stubs.rs`.
pub fn card_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_CARD_STUB",
            env!("CARGO_BIN_EXE_safix-card-stub"),
        )
    })
    .as_str()
}

/// The clan the bridge tests delegate across.
pub fn clan_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_CLAN_STUB",
            env!("CARGO_BIN_EXE_safix-clan-stub"),
        )
    })
    .as_str()
}

/// The `pass` the pass tests delegate across.
///
/// Unlike every other stub here it is not the only instrument for its
/// boundary: `checks.safix-pass-cli` drives the real `pass` over a store it
/// mints in its own `GNUPGHOME`, because this is the one target whose tool is
/// free-licensed and needs neither a network nor an account. See the head of
/// `tests/support/pass-stub.rs`.
pub fn pass_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_PASS_STUB",
            env!("CARGO_BIN_EXE_safix-pass-stub"),
        )
    })
    .as_str()
}

/// The recording client for offline 1Password tests.
pub fn op_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_OP_STUB", env!("CARGO_BIN_EXE_safix-op-stub")))
        .as_str()
}

/// The Dashlane command the dashlane tests delegate across, and the only `dcli`
/// any check runs.
pub fn dcli_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_DCLI_STUB",
            env!("CARGO_BIN_EXE_safix-dcli-stub"),
        )
    })
    .as_str()
}

/// The Proton Pass command the protonpass tests delegate across, and the only
/// `pass-cli` any check runs: every command past `--help` needs an account.
pub fn protonpass_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_PROTON_PASS_STUB",
            env!("CARGO_BIN_EXE_safix-protonpass-stub"),
        )
    })
    .as_str()
}

/// The Bitwarden Secrets Manager command the bws tests delegate across, and
/// the only `bws` any check runs: the package is unfree.
pub fn bws_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_BWS_STUB", env!("CARGO_BIN_EXE_safix-bws-stub")))
        .as_str()
}

/// The Passbolt command the passbolt tests delegate across.
///
/// `tests/passbolt_client.rs` holds its answers to the real client.
pub fn passbolt_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_PASSBOLT_STUB",
            env!("CARGO_BIN_EXE_safix-passbolt-stub"),
        )
    })
    .as_str()
}

/// The Keeper command the keeper tests delegate across, and the only `keeper`
/// any check runs.
pub fn keeper_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_KEEPER_STUB",
            env!("CARGO_BIN_EXE_safix-keeper-stub"),
        )
    })
    .as_str()
}

/// The `lpass` the lastpass tests delegate across.
///
/// `tests/lastpass_mock.rs` holds its answers to the real `lpass`, built against
/// the mock server its own test suite links; no test here reaches a vault.
pub fn lpass_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_LPASS_STUB",
            env!("CARGO_BIN_EXE_safix-lpass-stub"),
        )
    })
    .as_str()
}

/// The Bitwarden client the bitwarden tests delegate across.
///
/// The only `bw` this suite has: no check of this repository runs the real
/// client, because it cannot authenticate without a network and a `nix build`
/// has none — `modules/flake/checks/bitwarden.nix` records that absence where
/// the checks live. See the head of `tests/support/bw-stub.rs`.
pub fn bw_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_BW_STUB", env!("CARGO_BIN_EXE_safix-bw-stub")))
        .as_str()
}

/// The stand-in under `tests/support/` a registered store target's tests run,
/// by its binary's name.
pub fn store_stub(name: &str) -> String {
    let built = match name {
        "safix-pass-tree-stub" => env!("CARGO_BIN_EXE_safix-pass-tree-stub"),
        "safix-ejson-stub" => env!("CARGO_BIN_EXE_safix-ejson-stub"),
        "safix-kubectl-stub" => env!("CARGO_BIN_EXE_safix-kubectl-stub"),
        "safix-security-stub" => env!("CARGO_BIN_EXE_safix-security-stub"),
        "safix-setec-stub" => env!("CARGO_BIN_EXE_safix-setec-stub"),
        other => panic!("no stand-in is named {other}"),
    };
    std::env::var("SAFIX_TEST_STORE_STUBS")
        .map_or_else(|_| built.to_owned(), |suite| format!("{suite}/{name}"))
}

/// An environment as the run methods take it.
pub fn borrowed(extra: &[(String, String)]) -> Vec<(&str, &str)> {
    extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// The `secret-tool` the `secret_service` tests delegate across, everywhere but
/// `checks.safix-secret-service-cli`. See the head of
/// `tests/support/secret-tool-stub.rs`.
pub fn secret_tool_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_SECRET_TOOL_STUB",
            env!("CARGO_BIN_EXE_safix-secret-tool-stub"),
        )
    })
    .as_str()
}

/// The `bao` and `vault` the secret-server tests delegate across.
///
/// Not the only instrument for `OpenBao`: `checks.safix-openbao-cli` drives the
/// real `bao` against a `bao server -dev` it starts. `HashiCorp` Vault is unfree
/// in nixpkgs, so for it this stub is the only `vault` any check runs. See the
/// head of `tests/support/bao-stub.rs`.
pub fn bao_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_BAO_STUB", env!("CARGO_BIN_EXE_safix-bao-stub")))
        .as_str()
}

/// The `aws` the Secrets Manager and Parameter Store tests delegate across.
///
/// `checks.safix-aws-cli` holds the same vectors to the real CLI against moto;
/// the services themselves are run by no check. See the head of
/// `tests/support/aws-stub.rs`.
pub fn aws_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| located("SAFIX_TEST_AWS_STUB", env!("CARGO_BIN_EXE_safix-aws-stub")))
        .as_str()
}

/// The `gcloud`, `az` or `scw` a cloud secret store test delegates across, by
/// the word its variables carry.
///
/// None of the three services runs offline, so these stubs are the only ones
/// any check runs. See the heads of `tests/support/{gcloud,az,scw}-stub.rs`.
pub fn cloud_stub(tool: &str) -> &'static str {
    static GCLOUD: OnceLock<String> = OnceLock::new();
    static AZ: OnceLock<String> = OnceLock::new();
    static SCW: OnceLock<String> = OnceLock::new();
    match tool {
        "GCLOUD" => GCLOUD.get_or_init(|| {
            located(
                "SAFIX_TEST_GCLOUD_STUB",
                env!("CARGO_BIN_EXE_safix-gcloud-stub"),
            )
        }),
        "AZ" => {
            AZ.get_or_init(|| located("SAFIX_TEST_AZ_STUB", env!("CARGO_BIN_EXE_safix-az-stub")))
        }
        "SCW" => {
            SCW.get_or_init(|| located("SAFIX_TEST_SCW_STUB", env!("CARGO_BIN_EXE_safix-scw-stub")))
        }
        other => panic!("no cloud stub answers for {other}"),
    }
}

/// The `doppler` the Doppler tests delegate across, and the only one any check
/// runs: the service needs the network and an account. See the head of
/// `tests/support/doppler-stub.rs`.
pub fn doppler_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_DOPPLER_STUB",
            env!("CARGO_BIN_EXE_safix-doppler-stub"),
        )
    })
    .as_str()
}

/// The `infisical` the Infisical tests delegate across, and the only one any
/// check runs. See the head of `tests/support/infisical-stub.rs`.
pub fn infisical_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_INFISICAL_STUB",
            env!("CARGO_BIN_EXE_safix-infisical-stub"),
        )
    })
    .as_str()
}

/// The `curl` the Fly.io, Cloudflare, Vercel, GitLab and Heroku tests delegate
/// across, answering as each service.
///
/// No check reaches any of them. See the head of `tests/support/curl-stub.rs`.
pub fn curl_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_CURL_STUB",
            env!("CARGO_BIN_EXE_safix-curl-stub"),
        )
    })
    .as_str()
}

/// The token every run of those targets in this suite presents. Plainly
/// not one.
pub const CURL_FIXTURE_TOKEN: &str = "FlyV1 fm2_safix-fixture-token";

/// The master password every bitwarden run in this suite unlocks with.
///
/// Plainly not a credential, the way [`OP_FIXTURE_TOKEN`] is plainly not one,
/// and named in one place so [`Fixture::bitwarden_env`] can hand it to the stub
/// as a word that may not appear in an argument vector or an environment on any
/// invocation.
pub const BW_FIXTURE_PASSWORD: &str = "fixture-vault-master-password";

/// The identifier the stubbed client gives one item, derived from its name the
/// way `tests/support/bw-stub.rs`'s own `slug` derives it.
///
/// Restated here rather than shared, because the stub deliberately takes no
/// dependency of its own: a helper crate between the two would be a third thing
/// to keep in step. A drift between them fails every seeded fixture at once
/// rather than quietly, because the item the run reads would not be the item the
/// test wrote.
fn bitwarden_identifier(item: &str) -> String {
    let slug: String = item
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("{slug}-id")
}

/// The ssh-adjacent tools `safix upload` shells out to: `ssh-keygen`,
/// `ssh-to-age`, `ssh-keyscan` and `ssh`, one stub binary with four roles for
/// the reason `card_stub` is: the claims this suite drives against it are
/// about the delegation — that the identity conversion runs the named tool
/// and reaches no network, that a probe reads only what is offered, and that
/// a write streams the tarball and nothing besides — not about a real
/// network's behaviour, which no check in this repository reaches. See the
/// head of `tests/support/transport-stub.rs`.
pub fn transport_stub() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        located(
            "SAFIX_TEST_TRANSPORT_STUB",
            env!("CARGO_BIN_EXE_safix-transport-stub"),
        )
    })
    .as_str()
}

/// Where one of the three programs the suite drives is.
///
/// `CARGO_BIN_EXE_*` is an absolute path fixed when the test was compiled, and
/// it points inside the build directory of whatever compiled it. A check that
/// builds the suite once and then runs one test of it per attribute therefore
/// has to say where the three programs went, and these variables are how it
/// says so. The compiled-in path remains the answer when nothing says
/// otherwise, so a developer's `cargo test` needs no environment at all.
fn located(variable: &str, built: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| built.to_owned())
}

/// The line a test prints, and appends to `SAFIX_TEST_SKIP_LOG`, when it did not
/// run because the generator envelope cannot be applied here.
///
/// A fixed prefix so that a check, a workflow and a person can count the lines
/// rather than trust a green result line that says nothing about them.
pub const ENVELOPE_SKIP: &str = "skipped for want of the envelope:";

/// Whether the generator envelope can be applied on this machine, as the
/// runtime's own probe answers it.
///
/// Asked through the built binary: a throwaway fixture declares one script
/// generator and `safix generate` runs it, so the question is put to
/// `Envelope::probe` exactly as an operator's run puts it, with nothing in this
/// file deciding the answer by platform or by environment. A run that mints is
/// a yes; a refusal coded `sandbox_unavailable` is a no; any other outcome is a
/// defect and fails the test that asked, rather than being read as either.
///
/// Asked once per test binary, because availability is a property of the
/// machine and not of the test. The defect is kept as the answer rather than
/// raised inside the initialiser, so every test that asks fails with the
/// probe's own command output instead of the first one doing so and every
/// later one reading a poisoned cell.
pub fn envelope_applies() -> bool {
    static APPLIES: std::sync::LazyLock<Result<bool, String>> = std::sync::LazyLock::new(|| {
        let mut fixture = Fixture::new();
        fixture.make_sops_file(ALICE_FILE, &["api-token"]);
        fixture.seed_generator(
            "envelope-probe",
            ALICE_FILE,
            &[],
            &json!({
                "dependencies": [], "description": null,
                "files": {}, "prompts": {}, "share": false, "network": false,
                "runtimeInputs": ["coreutils"],
                "script": "printf 'probed' > \"$out/envelope-probe\"",
                "validation": null,
            }),
        );
        let run = fixture.run_graphical(&["generate", "alice", "envelope-probe"]);
        if run.succeeded() {
            return Ok(true);
        }
        if run.refusal_code() == "sandbox_unavailable" {
            return Ok(false);
        }
        Err(format!(
            "`safix generate alice envelope-probe` exited {:?}, which is neither a \
             mint nor the refusal sandbox_unavailable\n{}",
            run.code,
            run.combined()
        ))
    });
    match &*APPLIES {
        Ok(applies) => *applies,
        Err(defect) => {
            panic!("the envelope probe's run failed for a reason other than the envelope: {defect}")
        }
    }
}

/// Whether the calling test may go on to run a generator fragment.
///
/// Yes wherever [`envelope_applies`]. Where it does not, the test is skipped
/// with a record: [`ENVELOPE_SKIP`] and the test's name, on standard error
/// past libtest's capture and appended to the file `SAFIX_TEST_SKIP_LOG` names,
/// so the run that carried it can count it. `SAFIX_TEST_REQUIRE_SANDBOX` turns
/// the skip into a failure, and every check whose builder is known to apply the
/// envelope sets it, so a skip there cannot pass for coverage.
pub fn envelope_or_skip() -> bool {
    if envelope_applies() {
        return true;
    }
    let thread = std::thread::current();
    let test = format!(
        "{}::{}",
        env!("CARGO_CRATE_NAME"),
        thread.name().unwrap_or("<unnamed>")
    );
    assert!(
        std::env::var_os("SAFIX_TEST_REQUIRE_SANDBOX").is_none(),
        "{test} needs the generator envelope, the runtime's probe says it cannot be \
         applied here, and this run requires it"
    );
    let line = format!("{ENVELOPE_SKIP} {test}\n");
    std::io::stderr().write_all(line.as_bytes()).unwrap();
    if let Some(log) = std::env::var_os("SAFIX_TEST_SKIP_LOG") {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .unwrap();
    }
    false
}

/// What a run left on each stream, and what it exited with.
pub struct Run {
    /// The exit status, or `None` when the process was ended by a signal.
    pub code: Option<i32>,
    /// Standard output, unmodified: for `get` it is the value.
    pub stdout: Vec<u8>,
    /// Standard error, which is where every refusal and every progress line
    /// goes.
    pub stderr: String,
}

impl Run {
    /// Whether the run succeeded.
    pub fn succeeded(&self) -> bool {
        self.code == Some(0)
    }

    /// Standard output as text.
    pub fn output(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Both streams, for the assertions that do not care which one carried a
    /// line.
    pub fn combined(&self) -> String {
        format!("{}{}", self.output(), self.stderr)
    }

    /// Both streams as a failure message prints them.
    ///
    /// A run on a pseudo-terminal ends its lines `\r\n`, and nix's build log
    /// keeps only what follows a line's last carriage return, so every such
    /// line reached the second macOS run's log empty. Each `\r` is dropped
    /// here, in what is shown and never in what is asserted on.
    pub fn shown(&self) -> String {
        self.combined().replace('\r', "")
    }

    /// Assert the run succeeded, showing what it said when it did not.
    pub fn expect_success(self, what: &str) -> Self {
        assert!(
            self.succeeded(),
            "{what} exited {:?}\n{}",
            self.code,
            self.shown()
        );
        self
    }

    /// Assert the run was refused, showing what it said when it was not.
    pub fn expect_refusal(self, what: &str) -> Self {
        assert!(!self.succeeded(), "{what} was accepted\n{}", self.shown());
        self
    }

    /// Assert a phrase appears in what the operator was told.
    pub fn says(&self, phrase: &str) -> &Self {
        assert!(
            self.combined().contains(phrase),
            "the run does not say {phrase:?}\n{}",
            self.shown()
        );
        self
    }

    /// Assert a phrase does not appear in what the operator was told.
    pub fn silent_about(&self, phrase: &str) -> &Self {
        assert!(
            !self.combined().contains(phrase),
            "the run says {phrase:?} and must not\n{}",
            self.shown()
        );
        self
    }

    /// The refusal code the graphical reporter names, as `safix::<code>`.
    ///
    /// Only a run made with [`Fixture::run_graphical`] carries one: the plain
    /// reporter is the shell runtime's shape and prints prose alone.
    pub fn refusal_code(&self) -> String {
        self.stderr
            .lines()
            .find_map(|line| line.trim().strip_prefix("safix::"))
            .unwrap_or_else(|| panic!("no refusal code in:\n{}", self.stderr))
            .to_owned()
    }

    /// Standard output as the one JSON document `--json` promises, and
    /// nothing else beside it.
    ///
    /// With `SAFIX_JSON_CORPUS` set, a copy is written under the directory
    /// its `schema` field names, so the schema check can validate every
    /// document the suite saw.
    pub fn json(&self) -> Value {
        let text = self.output();
        let line = text
            .strip_suffix('\n')
            .unwrap_or_else(|| panic!("standard output does not end in one newline:\n{text}"));
        assert!(
            !line.contains('\n'),
            "standard output holds more than one line:\n{text}"
        );
        let document: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("standard output is not JSON ({error}):\n{text}"));
        assert!(
            document.is_object(),
            "the document is not an object:\n{text}"
        );
        if let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") {
            static WRITTEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let schema = document["schema"].as_str().unwrap_or("unnamed");
            let name = schema.split('/').next().unwrap_or(schema);
            let directory = Path::new(&root).join(name);
            std::fs::create_dir_all(&directory).unwrap();
            let label = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .replace("::", "-");
            let number = WRITTEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::fs::write(directory.join(format!("{label}-{number}.json")), line).unwrap();
        }
        document
    }
}

/// A repository the suite owns for the length of one test.
pub struct Fixture {
    /// The scratch directory everything lives under, on tmpfs.
    pub work: PathBuf,
    /// The repository the command operates on.
    pub repo: PathBuf,
    /// alice's recipient, minted here.
    pub alice: String,
    /// bob's recipient, minted here. His private half is destroyed as soon as the
    /// recipient is derived, which is also how the fixture shows that writing to
    /// a shared file needs no key but the writer's own.
    pub bob: String,
    /// A disk-backed directory this fixture alone writes into, where one is
    /// reachable — see [`Fixture::disk_staging_dir`].
    disk_staging: Option<PathBuf>,
    key_file: PathBuf,
    placements: Value,
    audiences: Value,
    /// `subject -> every key that subject can open a file with`, which is what
    /// names the custody behind a stanza the declared audience no longer covers.
    /// A machine belongs here beside a person: it holds a key, so a report that
    /// found its stanza can name it.
    subjects: Value,
    /// The subject records `flake.safix.lib.subjects` projects — every
    /// declared machine, service and group — which `upload` reads to tell a
    /// declared machine apart from an undeclared name or a person's. Distinct
    /// from [`Fixture::subjects`] above: that one is the recipients map, this
    /// one is the record set `safix upload` looks a machine name up in.
    subject_records: Value,
    /// The managers each organization declares, the consent each managed person
    /// declares, and each group's membership with the organizations covering it.
    /// `subjects` is not held here: [`Fixture::write_fixtures`] derives it the way
    /// the nix half does, so a fixture cannot declare a group whose members the
    /// name space does not carry.
    delegation: Value,
    /// The named rotation policies, as `flake.safix.lib.rotation` projects
    /// them. Empty by default, which is what a fleet that has never declared
    /// one evaluates to and what every test that declares none drives.
    rotation: Value,
    genplan: Value,
    bridge: Value,
    keepassxc: Value,
    /// The declared pass store, as `flake.safix.lib.pass` projects it.
    pass: Value,
    /// The declared vault, as `flake.safix.lib.bitwarden` projects it.
    bitwarden: Value,
    /// The declared 1Password mirror, as `flake.safix.lib.onepassword` projects
    /// it.
    onepassword: Value,
    /// Every store target added since the first four, by word, as
    /// `flake.safix.lib.stores` projects them.
    stores: Value,
    clan_flake: Option<PathBuf>,
    /// A second git repository this fixture also owns, once
    /// [`Fixture::declare_vault`] has stood one up. `None` is what makes
    /// `write_fixtures` answer `vaultDeclared: false`, which is every
    /// fixture's default: nothing about the vault is set up until a test asks
    /// for it.
    vault: Option<PathBuf>,
    /// The creation rules a test chose with [`Fixture::set_vault_rules`] in
    /// place of the ones a declared vault's audiences imply.
    vault_rules: Option<String>,
    /// The declaring flake's lock nodes the lock-bump disclosure reads back —
    /// each a name and the local path its `locked` source names. Empty by
    /// default, which is what `write_fixtures` answers with an empty
    /// `.locks.nodes` object, the same lock file a consumer who has never
    /// run `nix flake update <input>` for the vault carries.
    flake_lock_nodes: Vec<(String, PathBuf)>,
    extras: Vec<String>,
}

impl Fixture {
    /// A repository with the fixture policy committed, two people declared in
    /// the placements, and nothing minted.
    pub fn new() -> Self {
        Self::with_identities(identity_kind())
    }

    /// [`Fixture::new`] with alice and bob holding classic X25519 identities,
    /// whatever kind the run's fixture identities are: for a claim about a raw
    /// age file they share with a recipient that is always classic.
    pub fn with_classic_identities() -> Self {
        Self::with_identities(CLASSIC)
    }

    fn with_identities(kind: &str) -> Self {
        let work = scratch();
        let repo = work.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(work.join("tmp")).unwrap();
        let staging = work.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        permit_owner_only(&staging);
        // An empty access log in both state directories a run can use, so the
        // note a first record prints is absent from every expected stream but
        // the one the access-log tests provoke by removing it.
        for state in [work.join(".local/state/safix"), work.join("state/safix")] {
            std::fs::create_dir_all(&state).unwrap();
            permit_owner_only(&state);
            std::fs::File::create(state.join("access.jsonl")).unwrap();
            std::fs::set_permissions(
                state.join("access.jsonl"),
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )
            .unwrap();
        }

        // Every identity the harness mints is of one kind, asked for by name:
        // age 1.4 mints a post-quantum hybrid by default and age 1.3 does not,
        // and age refuses to encrypt one file to both kinds, so an unpinned
        // mint would make a fixture's recipients depend on which age is on
        // PATH. Classic X25519 unless `SAFIX_TEST_IDENTITY_KIND=hybrid`, which
        // runs a suite with every person holding a hybrid identity.
        let key_file = work.join("age-key.txt");
        run_to_success(
            keygen(kind).arg("-o").arg(&key_file),
            "minting alice's identity",
        );
        let alice = capture(confined("age-keygen").arg("-y").arg(&key_file));

        // Two distinct recipients rather than one key under two anchors, so
        // "the created file took its recipients from the creation rule" is a
        // claim a file encrypted to the writer alone would fail.
        let bob_key = work.join("bob-key.txt");
        run_to_success(
            keygen(kind).arg("-o").arg(&bob_key),
            "minting bob's identity",
        );
        let bob = capture(confined("age-keygen").arg("-y").arg(&bob_key));
        std::fs::remove_file(&bob_key).unwrap();

        let fixture = Self {
            work,
            repo,
            alice: alice.clone(),
            bob: bob.clone(),
            disk_staging: disk_backed_scratch(),
            key_file,
            placements: json!({
                "alice": {
                    "api-token":      placement(ALICE_FILE, "api-token", "api-token", "carries", "alice"),
                    "mail-password":  placement(ALICE_FILE, "mail-password", "mail-password", "private", "alice"),
                    "aliased-secret": placement(ALICE_FILE, "aliased-secret", "custom-key", "private", "alice"),
                    "wifi-psk":       placement(SHARED_FILE, "wifi-psk", "wifi-psk", "shared", "bob"),
                    "no-rule-secret": placement(
                        "secrets/safix/users/carol/secrets.yaml", "no-rule-secret", "no-rule-secret", "private", "alice"),
                    "not-yaml":       placement(
                        "secrets/safix/users/alice/secret.age", "not-yaml", "not-yaml", "private", "alice"),
                },
                "bob": {
                    "wifi-psk": placement(SHARED_FILE, "wifi-psk", "wifi-psk", "private", "bob"),
                },
            }),
            audiences: json!({
                ALICE_FILE: {
                    "audience": ["alice"],
                    "dir": "secrets/safix/users/alice",
                    "recipients": [alice],
                },
                SHARED_FILE: {
                    "audience": ["alice", "bob"],
                    "dir": "secrets/safix/shared/alice,bob",
                    "recipients": [alice, bob],
                },
            }),
            // A consumer who has never heard of clan evaluates exactly this,
            // and every test that does not declare a mapping drives it: the
            // bridge verbs have to be silent about an empty bridge rather than
            // refuse, and that is asserted by every other test's fixture being
            // this one.
            bridge: json!({ "clanFlake": null, "mappings": [] }),
            // The same statement about the mirror that `bridge` above makes about
            // clan: a consumer who has never heard of this evaluates exactly
            // this, and every test that declares no mapping drives it, so `sync`
            // has to be silent about an empty mirror rather than refuse.
            keepassxc: json!({ "database": null, "group": "safix", "mappings": [] }),
            // The same statement for the pass target, with the one difference
            // the option surface has: `store` carries the tool's own default,
            // because the tool has one. A fixture that declares no pass mapping
            // drives exactly this record, and a run over it reaches no store.
            pass: json!({ "store": "~/.password-store", "mappings": [] }),
            // The same statement for the vault: an undeclared server is a
            // working configuration rather than a missing declaration, because
            // the operator's own client already holds that configuration. A
            // fixture that declares no bitwarden mapping drives exactly this
            // record, and a run over it reaches no client at all.
            bitwarden: json!({ "server": null, "mappings": [] }),
            // The same statement again, for the target whose far side is a
            // remote service: an undeclared account is a working configuration
            // rather than a missing declaration, so `null` here is what every
            // fixture that declares no 1password mapping drives.
            onepassword: json!({ "account": null, "mappings": [] }),
            stores: json!({}),
            subjects: json!({ "alice": [alice.clone()], "bob": [bob.clone()] }),
            subject_records: json!({ "machines": {}, "services": {}, "groups": {} }),
            // What a fleet that has never heard of delegation evaluates to, and
            // every test that declares none drives it: the verbs have to consult
            // nothing for a target no delegation covers, which is the whole of the
            // compatibility promise.
            delegation: json!({ "managers": {}, "managedBy": {}, "groups": {} }),
            rotation: json!({}),
            clan_flake: None,
            vault: None,
            vault_rules: None,
            flake_lock_nodes: Vec::new(),
            genplan: json!({
                "alice": { "order": [], "outputs": {}, "inputs": {} },
                "bob":   { "order": [], "outputs": {}, "inputs": {} },
            }),
            extras: Vec::new(),
        };

        fixture.write_policy(&["alice", "bob"]);
        fixture.git(&["init", "-q"]);
        // The stub evaluates this project, so the file only has to exist, and
        // no test should see it in Git.
        std::fs::write(fixture.repo.join("flake.nix"), "{ outputs = _: { }; }\n").unwrap();
        std::fs::write(fixture.repo.join(".git/info/exclude"), "/flake.nix\n").unwrap();
        fixture.git(&["config", "user.email", "selftest@example.com"]);
        fixture.git(&["config", "user.name", "selftest"]);
        fixture.git(&["add", "-A"]);
        fixture.git(&["commit", "-q", "-m", "fixture: recipient policy"]);
        fixture.write_fixtures();
        fixture
    }

    // ── the fixture's own state ────────────────────────────────────────────

    /// The recipient policy, with the shared audience's rule granting the named
    /// anchors.
    ///
    /// One definition rather than one per caller: a rule granting fewer anchors
    /// than the declared audience is exactly the stale `.sops.yaml` a new file
    /// would be created through, and the narrowing test says only which anchors
    /// it grants.
    /// The anchor lines are rendered the way `tests/support/nix-stub.rs` renders
    /// the regenerated ones — one `  - &name key` per key a person holds — because
    /// the two documents are compared: a committed policy whose anchors are shaped
    /// differently from the regenerated one is drift `check` would report against a
    /// tree nothing moved. The recovery anchors are absent here and present there,
    /// and that asymmetry is the point rather than a mismatch: this file is written
    /// before any card exists, and the enrollment's edit is what adds one.
    pub fn write_policy(&self, shared_anchors: &[&str]) {
        let mut policy = String::from("keys:\n");
        write!(policy, "  - &alice {}\n  - &bob {}\n", self.alice, self.bob).unwrap();
        policy.push_str(&rules_block(shared_anchors));
        std::fs::write(self.repo.join(".sops.yaml"), policy).unwrap();
        std::fs::write(self.work.join("rules.txt"), rules_block(&["alice", "bob"])).unwrap();
    }

    /// Stand up a second git repository as this fixture's vault, and answer
    /// `vaultDeclared: true` from here on.
    ///
    /// Every placement and audience is projected from then on as the modules
    /// project it with a vault: a test keeps naming files and keys readably,
    /// and [`vault_file`] and [`vault_key`] give the names the vault holds.
    ///
    /// Returns the vault's own path. [`Fixture::environment`] never sets
    /// `SAFIX_VAULT_ROOT` itself — the vault-root resolution tests each need one of the four
    /// `SAFIX_VAULT_ROOT`/`vaultDeclared` combinations independently, and a
    /// method that chose one for them would take that away — so a caller
    /// wanting the well-formed pair passes the returned path through
    /// `run_env`'s `extra` as `SAFIX_VAULT_ROOT`.
    ///
    /// The vault repository is left with no commit: `git rev-parse
    /// --show-toplevel` answers a freshly initialized repository exactly as
    /// it answers a populated one, and the resolution and repository tests
    /// need the vault to hold nothing; a test that needs content there
    /// writes it.
    pub fn declare_vault(&mut self) -> PathBuf {
        let vault = self.work.join("vault");
        std::fs::create_dir_all(&vault).expect("a temporary directory can be made");
        let mut init = confined("git");
        init.arg("-C").arg(&vault).args(["init", "-q"]);
        run_to_success(&mut init, "initializing the vault repository");
        self.vault = Some(vault.clone());
        // A commit here is a test's own doing rather than safix's, and git
        // records one only for an author it can name. The fixture repository is
        // configured at birth for that reason and this one needs the same: a
        // machine whose hostname carries no domain — a build sandbox — leaves
        // git nothing to guess an address from.
        self.vault_git(&["config", "user.email", "selftest@example.com"]);
        self.vault_git(&["config", "user.name", "selftest"]);
        self.write_fixtures();
        vault
    }

    /// The vault's own path, once [`Fixture::declare_vault`] has stood one up.
    pub fn vault_root(&self) -> PathBuf {
        self.vault
            .clone()
            .expect("declare_vault before reading the vault's own path")
    }

    /// Declare a placement for a name with no generator.
    pub fn seed_output(&mut self, name: &str, file: &str) {
        self.placements["alice"][name] = placement(file, name, name, "private", "alice");
        self.write_fixtures();
    }

    /// Declare a placement for a public output: a path in the plaintext store
    /// rather than a key inside an encrypted document.
    ///
    /// `file` and `key` stay populated because the resolver populates them for
    /// every entry; what makes this public is `public` naming a path, which is
    /// the one field the runtime branches on.
    pub fn seed_public_output(&mut self, name: &str, path: &str) {
        self.placements["alice"][name] = json!({
            "file": ALICE_FILE, "key": name, "origin": "private",
            "owner": "alice", "shared": false, "generator": null,
            "public": path,
            "definitionRecord": format!("state/safix/definitions/alice/{name}"),
            "logicalFile": null, "logicalKey": null,
            "logicalPublic": null, "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/alice/{name}.stamps"),
            "logicalStamp": null,
            "rotation": null,
        });
        self.write_fixtures();
    }

    /// Declare one user's held name as an arbitrary placement, JSON built by
    /// the caller.
    ///
    /// The vault-migration tests' own tool: a document needing both an
    /// opaque and a readable form populated together, in one shot, is not
    /// any of the other seeders' job — each of those leaves the
    /// `logical*`/`definitionRecord` fields `null`, the no-vault answer.
    pub fn seed_vault_placement(&mut self, user: &str, name: &str, placement: Value) {
        self.placements[user][name] = placement;
        self.write_fixtures();
    }

    /// Declare the contract the flake's `flake.safix.lib.contract` evaluates
    /// to, as `flake.safix.delivery` projects it.
    pub fn declare_contract(&mut self, contract: &Value) {
        write_json(&self.work.join("contract.json"), contract);
    }

    /// The plaintext a public output holds, read straight off the repository.
    pub fn public_value(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.join(path))
            .unwrap_or_else(|cause| panic!("{path} is not readable: {cause}"))
    }

    /// Declare an entry both people carry and `shared = true` makes one value
    /// of: two placements, each with its carrier as owner, both naming one file
    /// and one key.
    pub fn seed_shared(&mut self, name: &str, file: &str) {
        for user in ["alice", "bob"] {
            self.placements[user][name] = json!({
                "file": file, "key": name, "origin": "carries",
                "owner": user, "shared": true, "generator": null, "public": null,
                // One record for the one value, keyed by the audience both
                // carriers read rather than by either carrier, which is what
                // the resolver emits and what keeps the two from reporting
                // drift against each other.
                "definitionRecord": format!("state/safix/definitions/shared/alice,bob/{name}"),
                "logicalFile": null, "logicalKey": null,
                "logicalPublic": null, "logicalRecord": null,
                "stampRecord": format!("state/safix/definitions/shared/alice,bob/{name}.stamps"),
                "logicalStamp": null,
                "rotation": null,
            });
        }
        self.write_fixtures();
    }

    /// Drop bob from a shared entry, leaving the remaining carrier's own file
    /// as its placement. The ciphertext is left exactly where it was, which is
    /// the state a revocation is discovered in.
    pub fn unshare_from(&mut self, name: &str, remaining: &str, file: &str) {
        if let Some(bob) = self.placements["bob"].as_object_mut() {
            bob.remove(name);
        }
        self.placements[remaining][name]["file"] = json!(file);
        self.write_fixtures();
    }

    /// Declare one file's audience, leaving the ciphertext exactly where it was.
    ///
    /// Narrowed, this is what every narrowing looks like to the runtime: a member
    /// removed from a group, a grant dropped, a machine's owner changed. The
    /// declarations record only the audience that is, so which of the three it
    /// was is not knowable from here — what is knowable is that a key on the file
    /// answers to a subject the audience no longer names.
    ///
    /// Widened, it is the other half of the same fact: the file does not move, so
    /// the convergence is a re-wrap of the file that is there.
    ///
    /// The format is the one the placements already seeded into the file declare,
    /// because `resolve.nix` takes both from the one entry: an audience that said
    /// nothing here would read as YAML over a raw age file, which no evaluation
    /// produces.
    pub fn set_audience(&mut self, file: &str, audience: &[&str], keys: &[&str]) {
        let format = self
            .placements
            .as_object()
            .into_iter()
            .flat_map(serde_json::Map::values)
            .filter_map(Value::as_object)
            .flat_map(serde_json::Map::values)
            .find(|placement| placement["file"] == json!(file))
            .and_then(|placement| placement["format"].as_str())
            .unwrap_or("yaml")
            .to_owned();
        self.audiences[file] = json!({
            "audience": audience,
            "dir": Path::new(file).parent().unwrap().to_str().unwrap(),
            "format": format,
            "recipients": keys,
        });
        self.write_fixtures();
    }

    /// The same, for a raw age file: the audience says `format = "age"`, as the
    /// module writes it for a placement of that format.
    pub fn set_raw_age_audience(&mut self, file: &str, audience: &[&str], keys: &[&str]) {
        self.set_audience(file, audience, keys);
        self.audiences[file]["format"] = json!("age");
        self.write_fixtures();
    }

    /// Stop declaring anything in `file`: drop its audience and every
    /// placement naming it, leaving the ciphertext where it is.
    ///
    /// What a declaration change leaves behind when the last entry an
    /// audience file held moves to another audience: the file is still in the
    /// tree and nothing names it any more.
    pub fn forget_file(&mut self, file: &str) {
        if let Some(audiences) = self.audiences.as_object_mut() {
            audiences.remove(file);
        }
        if let Some(users) = self.placements.as_object_mut() {
            for held in users.values_mut().filter_map(Value::as_object_mut) {
                held.retain(|_, placement| placement["file"] != json!(file));
            }
        }
        self.write_fixtures();
    }

    /// Remove a person from the declarations altogether: what they hold,
    /// their keys, and their generator plan.
    pub fn forget_user(&mut self, user: &str) {
        for map in [&mut self.placements, &mut self.subjects, &mut self.genplan] {
            if let Some(map) = map.as_object_mut() {
                map.remove(user);
            }
        }
        self.write_fixtures();
    }

    /// Declare a subject's own keys, which is what turns a stanza on a file into a
    /// name a report can print.
    ///
    /// One method for a person and for a machine, because the projection this
    /// stands for is one map over both: a group is absent from it by construction —
    /// its recipients are its members' — and so is a service, whose recipients are
    /// its machines'.
    pub fn declare_subject(&mut self, subject: &str, keys: &[&str]) {
        self.subjects[subject] = json!(keys);
        self.write_fixtures();
    }

    /// Declare a machine in `flake.safix.lib.subjects.machines`, the record set
    /// `safix upload` resolves a name against, and — when `recipient` is given —
    /// its recipient in the same map [`Fixture::declare_subject`] writes,
    /// exactly as `modules/flake/safix/default.nix`'s own `recipients`
    /// projection carries an empty list for a machine with none.
    pub fn declare_machine(&mut self, machine: &str, recipient: Option<&str>) {
        self.subject_records["machines"][machine] = json!({ "owner": null, "tags": [] });
        let keys: Vec<&str> = recipient.into_iter().collect();
        self.subjects[machine] = json!(keys);
        self.write_fixtures();
    }

    /// Declare a machine whose recipient is not known yet, named by these
    /// files' audiences, as the module projects one: a `pending` field on its
    /// record and on each file that waits for it, and no key anywhere.
    pub fn declare_pending_machine(&mut self, machine: &str, files: &[&str]) {
        self.declare_machine(machine, None);
        self.subject_records["machines"][machine]["pending"] = json!(true);
        for file in files {
            self.audiences[*file]["pending"] = json!([machine]);
        }
        self.write_fixtures();
    }

    /// Declare one more person in the tree the evaluation reads, with a recipient.
    ///
    /// The recipient policy's keys block is derived from the tracked declarations
    /// rather than from the fixture, so a rule that grants a new anchor needs the
    /// person behind it declared here or the regenerated policy references an
    /// anchor it never defines.
    pub fn declare_person(&self, user: &str, recipient: &str) {
        self.write_declaration(user, recipient);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", &format!("fixture: declare {user}")]);
    }

    /// One person's declaration file, uncommitted.
    ///
    /// The template is here rather than at each caller because the nix stub reads
    /// a recipient back out of it by matching `recipient = "…"`, so the shape is
    /// part of what the stub answers rather than incidental formatting.
    fn write_declaration(&self, user: &str, recipient: &str) {
        std::fs::create_dir_all(self.repo.join("safix/users")).unwrap();
        let declaration = format!(
            "{{\n  flake.safix.users.{user} = {{\n    recipient = \"{recipient}\";\n    carries = {{ }};\n    private = {{ }};\n  }};\n}}\n"
        );
        std::fs::write(
            self.repo.join(format!("safix/users/{user}.nix")),
            declaration,
        )
        .unwrap();
    }

    /// One person's declaration, written verbatim and committed.
    ///
    /// What a test asserting a text edit needs: the file the verb edits, in a
    /// shape that test chose, rather than the three-line scaffold
    /// [`Fixture::write_declaration`] writes.
    pub fn write_declaration_text(&self, user: &str, declaration: &str) {
        std::fs::create_dir_all(self.repo.join("safix/users")).unwrap();
        std::fs::write(
            self.repo.join(format!("safix/users/{user}.nix")),
            declaration,
        )
        .unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "fixture: a declaration to edit"]);
    }

    /// That declaration as it stands now.
    #[must_use]
    pub fn declaration_text(&self, user: &str) -> String {
        std::fs::read_to_string(self.repo.join(format!("safix/users/{user}.nix"))).unwrap()
    }

    /// The recipient policy, committed and generated alike, over one audience.
    ///
    /// [`Fixture::write_policy`] deliberately leaves the generated half naming
    /// alice and bob whatever the committed half names, which is how a stale
    /// artifact is fixtured. A test about a re-wrap needs the two to agree, or
    /// what `fix` writes and what it re-wraps to disagree by construction.
    pub fn write_policy_agreeing(&self, shared_anchors: &[&str]) {
        self.write_policy(shared_anchors);
        std::fs::write(self.work.join("rules.txt"), rules_block(shared_anchors)).unwrap();
    }

    /// Declare a generator and derive its run-plan entry from the same record
    /// the command reads.
    ///
    /// `inputs` is computed the way `modules/flake/safix/resolve.nix` computes
    /// it — prompts and dependencies in one name space, hyphens mapped to
    /// underscores — so a change to that mapping on one side and not the other
    /// fails here.
    pub fn seed_generator(&mut self, name: &str, file: &str, outputs: &[&str], record: &Value) {
        self.seed_generator_as("alice", name, file, outputs, record);
    }

    /// [`Fixture::seed_generator`] for any declared person.
    pub fn seed_generator_as(
        &mut self,
        user: &str,
        name: &str,
        file: &str,
        outputs: &[&str],
        record: &Value,
    ) {
        self.placements[user][name] = json!({
            "file": file, "key": name, "origin": "private",
            "owner": user, "shared": false, "generator": record.clone(),
            "public": null,
            "definitionRecord": format!("state/safix/definitions/{user}/{name}"),
            "logicalFile": null, "logicalKey": null,
            "logicalPublic": null, "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{user}/{name}.stamps"),
            "logicalStamp": null,
            "rotation": null,
        });

        // Keyed by the declared name, which is how `resolve.nix` emits the plan
        // now that the script addresses its inputs by path rather than through a
        // shell identifier.
        let mut inputs = serde_json::Map::new();
        if let Some(prompts) = self.placements[user][name]["generator"]["prompts"].as_object() {
            for prompt in prompts.keys() {
                inputs.insert(prompt.clone(), json!({ "kind": "prompt", "name": prompt }));
            }
        }
        if let Some(dependencies) =
            self.placements[user][name]["generator"]["dependencies"].as_array()
        {
            for dependency in dependencies.iter().filter_map(Value::as_str) {
                inputs.insert(
                    dependency.to_owned(),
                    json!({ "kind": "dependency", "name": dependency }),
                );
            }
        }

        let mut declared = vec![name.to_owned()];
        declared.extend(outputs.iter().map(|output| (*output).to_owned()));
        self.genplan[user]["order"]
            .as_array_mut()
            .unwrap()
            .push(json!(name));
        self.genplan[user]["outputs"][name] = json!(declared);
        self.genplan[user]["inputs"][name] = Value::Object(inputs);
        self.write_fixtures();
    }

    /// Grant `owner`'s `name` to `grantee` as the resolver places a grant: the
    /// owner's placement, generator and all, under origin `shared`, and
    /// nothing in the grantee's run plan.
    pub fn grant(&mut self, owner: &str, name: &str, grantee: &str) {
        let mut placement = self.placements[owner][name].clone();
        placement["origin"] = json!("shared");
        self.placements[grantee][name] = placement;
        self.write_fixtures();
    }

    /// Replace a declared generator's record, leaving its run-plan entry alone.
    ///
    /// What an operator editing a declaration does: the generator still writes the
    /// same outputs and still sits where it sat in the order, and what changed is
    /// the record the runtime reads. [`Fixture::seed_generator`] appends to the
    /// order, so calling it twice for one name declares that generator twice —
    /// which is a fleet the resolver refuses rather than an edit.
    pub fn edit_generator(&mut self, name: &str, record: &Value) {
        self.placements["alice"][name]["generator"] = record.clone();
        self.write_fixtures();
    }

    /// Declare the entry an enrollment stores a card's PIN and PUK under.
    ///
    /// The stand-in for what an evaluation computes once `safix enroll` has added
    /// the name to the person's `private` set: the placements this stub answers
    /// with are documents the harness writes, and the run cannot make an
    /// evaluation happen. The claim that the name reaches the declaration is
    /// asserted against the declaration itself; this is what lets the write path
    /// resolve it afterwards.
    pub fn seed_card_custody(&mut self, serial: &str) {
        let name = format!("card-{serial}-piv-access");
        self.placements["alice"][&name] = placement(ALICE_FILE, &name, &name, "private", "alice");
        self.write_fixtures();
    }

    /// Declare one organization's managers, and every person consenting to its
    /// management.
    ///
    /// Both halves at once because both are needed for a scaffold to be judged at
    /// all: an organization's managers reach nobody until somebody's own record
    /// names it.
    pub fn delegate(&mut self, organization: &str, managers: &[&str], managed: &[&str]) {
        self.delegation["managers"][organization] = json!(managers);
        for person in managed {
            self.delegation["managedBy"][*person] = json!(organization);
        }
        self.write_fixtures();
    }

    /// Declare one group: its membership, and the organizations whose silo
    /// declarations cover it.
    ///
    /// The coverage arrives as data because that is how the runtime reads it: the
    /// silo sets and the expansion that decides it live in `resolve.nix`, and
    /// `modules/flake/checks/subjects.nix` is where that computation is held to
    /// literals.
    pub fn declare_group(&mut self, group: &str, members: &[&str], organizations: &[&str]) {
        self.delegation["groups"][group] = json!({
            "members": members,
            "organizations": organizations,
        });
        self.write_fixtures();
    }

    /// Declare a person who holds nothing, as the placements carry one.
    ///
    /// Every declared person has a row there, empty when they hold no secret, and
    /// that row is what makes them a name the runtime can match a commit's
    /// identity against.
    pub fn seed_holder_of_nothing(&mut self, user: &str) {
        self.placements[user] = json!({});
        self.write_fixtures();
    }

    pub fn signing_key(&self, name: &str) -> (PathBuf, String) {
        let path = self.work.join(name);
        run_to_success(
            confined("ssh-keygen")
                .env("HOME", &self.work)
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&path),
            "minting a signing key",
        );
        let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        (path, public)
    }

    /// Mint an ed25519 SSH key in this fixture's scratch directory and answer
    /// its public line, comment included.
    ///
    /// The private half stays beside it, unread: the raw age checks judge a
    /// header, which needs no identity. Each call mints a key of its own.
    pub fn ssh_recipient(&self) -> String {
        let mut nth = 0_u32;
        let path = loop {
            let candidate = self.work.join(format!("ssh-key-{nth}"));
            if !candidate.exists() {
                break candidate;
            }
            nth += 1;
        };
        run_to_success(
            confined("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C"])
                .arg(format!("fixture-{nth}"))
                .arg("-f")
                .arg(&path),
            "minting an SSH key",
        );
        let mut public = path.into_os_string();
        public.push(".pub");
        std::fs::read_to_string(public).unwrap().trim().to_owned()
    }

    /// Declare `name` for `user` as a raw age entry — `format = "age"`, one
    /// file of its own, its audience record beside its stamp — and answer the
    /// file's repository-relative path.
    ///
    /// The audience is not declared here: a test names who the file is held
    /// to with [`Fixture::set_audience`], which is also what puts the file in
    /// the governed set.
    pub fn place_raw_age(&mut self, user: &str, name: &str) -> String {
        let file = format!("secrets/safix/users/{user}/{name}.age");
        self.placements[user][name] = json!({
            "file": file, "format": "age", "key": "", "origin": "private",
            "owner": user, "shared": false, "generator": null, "public": null,
            "definitionRecord": format!("state/safix/definitions/{user}/{name}"),
            "logicalFile": null, "logicalKey": null,
            "logicalPublic": null, "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{user}/{name}.stamps"),
            "logicalStamp": null,
            "audienceRecord": format!("state/safix/definitions/{user}/{name}.audience"),
            "logicalAudience": null,
            "rotation": null,
        });
        self.write_fixtures();
        file
    }

    /// One group's declaration file, tracked, exactly as given.
    ///
    /// The text is the caller's because the shapes a declaration can be in are
    /// what the editor's claims are about: a list on one line, a name per line, or
    /// a value computed elsewhere that it must refuse rather than compound.
    pub fn write_group_declaration(&self, group: &str, declaration: &str) {
        std::fs::create_dir_all(self.repo.join("safix/groups")).unwrap();
        std::fs::write(
            self.repo.join(format!("safix/groups/{group}.nix")),
            declaration,
        )
        .unwrap();
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", &format!("fixture: declare {group}")]);
    }

    /// The identity every commit this fixture's runs make will carry.
    ///
    /// Written into the repository's own configuration rather than into the
    /// environment, because that is what the delegation check reads and what
    /// `git commit` will write: the two cannot be made to disagree here any more
    /// than they can at an operator's terminal.
    pub fn commit_as(&self, name: &str, email: &str) {
        self.git(&["config", "user.name", name]);
        self.git(&["config", "user.email", email]);
    }

    /// Name a file the consumer governs without declaring a secret in it.
    pub fn govern_extra(&mut self, path: &str) {
        self.extras = vec![path.to_owned()];
        self.write_fixtures();
    }

    /// Configure the onboarding hook, as the shell fragment a consumer declares.
    pub fn set_hook(&self, script: Option<&str>) {
        let hook = script.map_or(Value::Null, |text| json!(text));
        std::fs::write(self.work.join("hook.json"), hook.to_string()).unwrap();
    }

    /// Configure the enrollment hook, which is the onboarding one's counterpart.
    pub fn set_enroll_hook(&self, script: Option<&str>) {
        let hook = script.map_or(Value::Null, |text| json!(text));
        std::fs::write(self.work.join("enroll-hook.json"), hook.to_string()).unwrap();
    }

    /// Declare age plugins, as `flake.safix.lib.agePlugins` publishes them:
    /// the declared set with the card plugin beside it. Never called, the
    /// attribute is absent and the card plugin alone is declared.
    pub fn set_age_plugins(&self, plugins: &Value) {
        let mut published = plugins.clone();
        published["yubikey"] = json!({ "interactive": true, "generate": null });
        write_json(&self.work.join("age-plugins.json"), &published);
    }

    /// Name the flake the mappings' clan side lives in.
    ///
    /// Every mapping declares one `clanFlake`, and a stubbed clan does not read
    /// it, so the fixture repository is the harmless default. Call this before
    /// [`Fixture::seed_mapping`].
    pub fn clan_flake_is(&mut self, flake: &Path) {
        self.clan_flake = Some(flake.to_owned());
        self.bridge["clanFlake"] = json!(flake.to_string_lossy());
        self.write_fixtures();
    }

    /// Declare one bridge mapping, as `flake.safix.bridge` resolves it.
    ///
    /// The shape is the one `modules/flake/safix/default.nix` projects: the
    /// clan flake once for the consumer, and one record per mapping carrying
    /// the attribute name it was declared under. Built rather than pasted, so
    /// a field added on the nix side has to be added here too and the fixture
    /// cannot drift into answering an older schema.
    pub fn seed_mapping(
        &mut self,
        id: &str,
        direction: &str,
        clan: (&str, &str, &str),
        safix: (&str, &str),
    ) {
        let (machine, generator, file) = clan;
        let (user, name) = safix;
        self.ensure_private_placement(user, name);
        self.bridge["clanFlake"] = json!(
            self.clan_flake
                .clone()
                .unwrap_or_else(|| self.repo.clone())
                .to_string_lossy()
        );
        self.bridge["mappings"].as_array_mut().unwrap().push(json!({
            "id": id,
            "direction": direction,
            "clan": {
                "placement": "per-machine",
                "machine": machine,
                "generator": generator,
                "file": file,
            },
            "safix": { "user": user, "name": name },
        }));
        self.write_fixtures();
    }

    /// Register a private placement for a mapping's safix side when this
    /// fixture never seeded one, so a brand-new mapping name resolves
    /// against a secret `flake.safix.users` actually holds rather than
    /// refusing with "is not a secret ... holds".
    fn ensure_private_placement(&mut self, user: &str, name: &str) {
        if self.placements[user].get(name).is_none() {
            let file = format!("secrets/safix/users/{user}/secrets.yaml");
            self.placements[user][name] = placement(&file, name, name, "private", user);
        }
    }
    /// Declare one shared-placement bridge mapping: the clan side names a
    /// generator and a file but no machine, the way a `placement = "shared"`
    /// declaration resolves.
    pub fn seed_shared_mapping(
        &mut self,
        id: &str,
        direction: &str,
        clan: (&str, &str),
        safix: (&str, &str),
    ) {
        let (generator, file) = clan;

        let (user, name) = safix;
        self.ensure_private_placement(user, name);
        self.bridge["clanFlake"] = json!(
            self.clan_flake
                .clone()
                .unwrap_or_else(|| self.repo.clone())
                .to_string_lossy()
        );
        self.bridge["mappings"].as_array_mut().unwrap().push(json!({
            "id": id,
            "direction": direction,
            "clan": {
                "placement": "shared",
                "machine": null,
                "generator": generator,
                "file": file,
            },
            "safix": { "user": user, "name": name },
        }));
        self.write_fixtures();
    }

    /// Declare one two-way bridge mapping, and mint its companion placement
    /// beside the mapped entry's own \u{2014} the fixture's own hand-built
    /// counterpart to `bridge.nix`'s `companionsOf`: the same file, owner and
    /// shared-ness as the mapped entry already carries, a key suffixed
    /// `-safix-bridge-sync-state`, and no generator of its own. Without this
    /// the companion's own `set::run_committing` write has no placement to
    /// resolve against and refuses with `UnknownName`.
    pub fn seed_two_way_mapping(
        &mut self,
        id: &str,
        clan: (&str, &str, &str),
        safix: (&str, &str),
    ) {
        self.seed_mapping(id, "two-way", clan, safix);

        let (user, name) = safix;
        let mapped = self.placements[user][name].clone();
        let file = mapped["file"].as_str().unwrap_or(ALICE_FILE).to_owned();
        let owner = mapped["owner"].as_str().unwrap_or(user).to_owned();
        let shared = mapped["shared"].as_bool().unwrap_or(false);
        let companion = format!("{name}-safix-bridge-sync-state");
        self.placements[user][companion.as_str()] = json!({
            "file": file, "key": companion, "origin": "private",
            "owner": owner, "shared": shared, "generator": null, "public": null,
            "definitionRecord": format!("state/safix/definitions/{owner}/{companion}"),
            "logicalFile": null, "logicalKey": null,
            "logicalPublic": null, "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{owner}/{companion}.stamps"),
            "logicalStamp": null,
            "rotation": null,
        });
        self.write_fixtures();
    }

    /// Declare one shared-placement two-way bridge mapping, and mint its
    /// companion placement the same way [`Self::seed_two_way_mapping`] does
    /// for a per-machine one.
    pub fn seed_two_way_mapping_shared(
        &mut self,
        id: &str,
        clan: (&str, &str),
        safix: (&str, &str),
    ) {
        self.seed_shared_mapping(id, "two-way", clan, safix);

        let (user, name) = safix;
        let mapped = self.placements[user][name].clone();
        let file = mapped["file"].as_str().unwrap_or(ALICE_FILE).to_owned();
        let owner = mapped["owner"].as_str().unwrap_or(user).to_owned();
        let shared = mapped["shared"].as_bool().unwrap_or(false);
        let companion = format!("{name}-safix-bridge-sync-state");
        self.placements[user][companion.as_str()] = json!({
            "file": file, "key": companion, "origin": "private",
            "owner": owner, "shared": shared, "generator": null, "public": null,
            "definitionRecord": format!("state/safix/definitions/{owner}/{companion}"),
            "logicalFile": null, "logicalKey": null,
            "logicalPublic": null, "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{owner}/{companion}.stamps"),
            "logicalStamp": null,
            "rotation": null,
        });
        self.write_fixtures();
    }

    /// Remove a previously declared bridge mapping by id, as if it had never
    /// been declared this run.
    ///
    /// The fixture's own way of simulating a mapping removed from the
    /// declarations between two runs against the same clan: nothing here
    /// touches the stubbed clan's own store, only the declarations the next
    /// run reads.
    pub fn forget_mapping(&mut self, id: &str) {
        if let Some(mappings) = self.bridge["mappings"].as_array_mut() {
            mappings.retain(|mapping| mapping["id"] != json!(id));
        }
        self.write_fixtures();
    }
    /// Declare one keepassxc mapping, as `flake.safix.lib.keepassxc` resolves it.
    ///
    /// The shape is the one `modules/flake/safix/default.nix` projects: the
    /// database and the group once for the consumer, and one record per mapping
    /// carrying the attribute name it was declared under, its two sides, and
    /// the fields record the database half declares. Built rather than pasted,
    /// so a field added on the nix side has to be added here too and the
    /// fixture cannot drift into answering an older schema.
    ///
    /// `fields` is the record itself — `json!({})` for a mapping declaring
    /// none, `json!({"username": "alice@example.com"})` for one declaring a
    /// literal, `json!({"notes": {"entry": "grafana-note"}})` for one naming
    /// another entry. It is always emitted, because `KdbxSide` carries no
    /// serde default for it.
    pub fn seed_sync_mapping(
        &mut self,
        id: &str,
        mode: &str,
        safix: (&str, &str),
        path: &str,
        fields: serde_json::Value,
    ) {
        let (user, name) = safix;
        self.keepassxc["database"] = json!(self.kdbx().to_string_lossy());
        // Built as a map so the record owns the fields it was handed: the
        // database half is a path and a fields record, and `KdbxSide` carries
        // no serde default for the second, so it is always emitted.
        let mut kdbx = serde_json::Map::new();
        kdbx.insert("path".to_owned(), json!(path));
        kdbx.insert("fields".to_owned(), fields);
        self.keepassxc["mappings"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id,
                "mode": mode,
                "safix": { "user": user, "name": name },
                "kdbx": Value::Object(kdbx),
            }));
        self.write_fixtures();
    }

    /// Declare the group every mapping's entry path is relative to.
    pub fn sync_group_is(&mut self, group: &str) {
        self.keepassxc["group"] = json!(group);
        self.write_fixtures();
    }

    /// Declare mappings and no database, which is the state `sync` refuses in.
    pub fn forget_the_database(&mut self) {
        self.keepassxc["database"] = Value::Null;
        self.write_fixtures();
    }

    /// The database path the fixture declares.
    ///
    /// Inside the fixture's own scratch directory, which is on tmpfs and removed
    /// on every exit path. Nothing in this suite ever names a database of the
    /// operator's, and `refuse_a_real_database` is the structural guard that makes
    /// that a property rather than a habit.
    pub fn kdbx(&self) -> PathBuf {
        self.work.join("fixture.kdbx")
    }

    /// What the modelled database holds for one entry, if it holds anything.
    pub fn store_holds(&self, entry: &str) -> Option<String> {
        from_hex(
            &std::fs::read_to_string(
                self.card_spool()
                    .join(format!("kdbx-{}", entry.replace('/', "%"))),
            )
            .ok()?,
        )
    }

    /// Put a value into the modelled database without going through safix.
    ///
    /// The person's own edit, which is what every divergence fixture is: it
    /// creates the groups the path needs, then the entry, exactly as the model's
    /// own `add` would.
    pub fn store_seed(&self, entry: &str, value: &str) {
        let spool = self.card_spool();
        std::fs::create_dir_all(&spool).unwrap();

        let mut groups: Vec<String> = read_lines(&spool.join("kdbx-groups"));
        let mut path = String::new();
        let mut segments: Vec<&str> = entry.split('/').collect();
        segments.pop();
        for segment in segments {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(segment);
            if !groups.contains(&path) {
                groups.push(path.clone());
            }
        }
        write_lines(&spool.join("kdbx-groups"), &groups);

        let mut entries: Vec<String> = read_lines(&spool.join("kdbx-entries"));
        // The record the stub keeps: the path, then its three fields, tab
        // separated. A seeded entry carries none of them, which is a person
        // typing a password and nothing else.
        let line = format!("{entry}\t");
        if !entries.iter().any(|held| held.starts_with(&line)) {
            entries.push(format!("{entry}\t\t\t"));
        }
        write_lines(&spool.join("kdbx-entries"), &entries);

        std::fs::write(
            spool.join(format!("kdbx-{}", entry.replace('/', "%"))),
            to_hex(value),
        )
        .unwrap();
    }

    /// Put fields on an already-seeded entry without going through safix.
    ///
    /// The other half of [`Fixture::store_seed`]: the person typed a username
    /// or a URL into the entry themselves, which is what a field divergence
    /// fixture is. Named fields only — one the call does not name keeps
    /// whatever the record held.
    pub fn store_seed_fields(&self, entry: &str, fields: &[(&str, &str)]) {
        let spool = self.card_spool();
        let path = spool.join("kdbx-entries");
        let prefix = format!("{entry}\t");
        let mut entries: Vec<String> = read_lines(&path);
        let at = entries
            .iter()
            .position(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("{entry} is not in the modelled database"));
        let held = entries[at].clone();
        let mut held: Vec<String> = ["username", "url", "notes"]
            .into_iter()
            .zip(held.split('\t').skip(1).chain(std::iter::repeat("")))
            .map(|(name, value)| {
                fields
                    .iter()
                    .find(|(wanted, _)| *wanted == name)
                    .map_or_else(|| value.to_owned(), |(_, given)| (*given).to_owned())
            })
            .collect();
        held.insert(0, entry.to_owned());
        entries[at] = held.join("\t");
        write_lines(&path, &entries);
    }

    /// Every entry the modelled database holds, in path order.
    pub fn store_entries(&self) -> Vec<String> {
        read_lines(&self.card_spool().join("kdbx-entries"))
            .into_iter()
            .filter_map(|line| line.split_once('\t').map(|(name, _)| name.to_owned()))
            .collect()
    }

    /// Every field the modelled database holds for one entry, by name.
    ///
    /// Only the ones the entry carries: a field the record leaves empty is one
    /// the entry does not have, which is what the stub's own empty-line answer
    /// means on the other side of the same record.
    pub fn store_fields(&self, entry: &str) -> BTreeMap<String, String> {
        let prefix = format!("{entry}\t");
        read_lines(&self.card_spool().join("kdbx-entries"))
            .into_iter()
            .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .map(|held| {
                ["username", "url", "notes"]
                    .into_iter()
                    .zip(held.split('\t'))
                    .filter(|(_, value)| !value.is_empty())
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// One field the modelled database holds for one entry, empty when the
    /// entry does not carry it.
    pub fn store_field(&self, entry: &str, field: &str) -> String {
        self.store_fields(entry)
            .get(field)
            .cloned()
            .unwrap_or_default()
    }

    /// Every argument vector the store's own command was invoked with, in order.
    ///
    /// What the burst discipline is asserted against: the words of each
    /// invocation, so a read between two writes is visible as a line.
    pub fn store_invocations(&self) -> Vec<String> {
        self.card_recorded("kdbx-argv")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The environment a sync run needs: the store's own command pointed at the
    /// stub, and the spool it records into.
    ///
    /// Two variables rather than one for the reason [`Fixture::card_env`] has
    /// four: the runtime reaches the tool by its own override, and a single one
    /// would let a rename go unnoticed.
    pub fn store_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_KEEPASSXC_CLI".to_owned(), card_stub().to_owned()),
            (
                "SAFIX_CARD_STUB_SPOOL".to_owned(),
                self.card_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Declare one pass mapping, as `flake.safix.lib.pass` resolves it.
    ///
    /// The shape is the one `modules/flake/safix/default.nix` projects: the
    /// store root once for the consumer, and one record per mapping carrying
    /// the attribute name it was declared under, its two sides, and the fields
    /// record the store half declares. Built rather than pasted, so a field
    /// added on the nix side has to be added here too and the fixture cannot
    /// drift into answering an older schema.
    ///
    /// `fields` is the record itself — `json!({})` for a mapping declaring
    /// none. It is always emitted, because `PassSide` carries no serde default
    /// for it.
    ///
    /// The store root is set to the fixture's own scratch directory here rather
    /// than left at the tool's default, which is what
    /// [`refuse_a_real_store`]'s second half checks: a fixture that reached the
    /// operator's `~/.password-store` is refused before a process is spawned.
    pub fn seed_pass_mapping(
        &mut self,
        id: &str,
        mode: &str,
        safix: (&str, &str),
        path: &str,
        fields: serde_json::Value,
    ) {
        let (user, name) = safix;
        self.pass["store"] = json!(self.pass_store().to_string_lossy());
        let mut side = serde_json::Map::new();
        side.insert("path".to_owned(), json!(path));
        side.insert("fields".to_owned(), fields);
        self.pass["mappings"].as_array_mut().unwrap().push(json!({
            "id": id,
            "mode": mode,
            "safix": { "user": user, "name": name },
            "pass": Value::Object(side),
        }));
        self.write_fixtures();
    }

    /// Declare a store root of the fixture's own choosing.
    ///
    /// For the one test that declares a store which is not a store: the
    /// absent-store refusal is about a declared location, so a fixture has to
    /// be able to declare one. Still inside the scratch directory, which is
    /// what [`refuse_a_real_store`] requires of every declaration.
    pub fn pass_store_is(&mut self, store: &Path) {
        self.pass["store"] = json!(store.to_string_lossy());
        self.write_fixtures();
    }

    /// The store root the fixture declares.
    ///
    /// Inside the fixture's own scratch directory, which is on tmpfs and
    /// removed on every exit path. Nothing in this suite ever names a store of
    /// the operator's, and [`refuse_a_real_store`] is the structural guard that
    /// makes that a property rather than a habit.
    pub fn pass_store(&self) -> PathBuf {
        self.work.join("password-store")
    }

    /// Where the stubbed `secret-tool` keeps its keyring, its records and its
    /// switches.
    pub fn secret_service_spool(&self) -> PathBuf {
        self.work.join("secret-tool-spool")
    }

    /// The environment that points a secret-service run at the stub.
    ///
    /// `DBUS_SESSION_BUS_ADDRESS` names a socket inside the scratch directory
    /// that nothing listens on, so a run that escaped `SAFIX_SECRET_TOOL` and
    /// reached a real `secret-tool` would find no keyring rather than the
    /// operator's. [`refuse_a_real_keyring`] requires both.
    pub fn secret_service_env(&self) -> Vec<(String, String)> {
        vec![
            (
                "SAFIX_SECRET_TOOL".to_owned(),
                secret_tool_stub().to_owned(),
            ),
            (
                "SAFIX_SECRET_TOOL_STUB_SPOOL".to_owned(),
                self.secret_service_spool().to_string_lossy().into_owned(),
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                format!("unix:path={}", self.work.join("no-bus").display()),
            ),
        ]
    }

    /// Where the stubbed `pass` keeps its own store, its spool and its
    /// switches.
    pub fn pass_spool(&self) -> PathBuf {
        self.work.join("pass-spool")
    }

    /// Make the declared root a store: a directory carrying a `.gpg-id`.
    ///
    /// The `.gpg-id` is the one file the fixture writes into the root the
    /// runtime is pointed at, and it holds a synthetic recipient. safix reads
    /// whether one exists and never writes one, so the preflight has to have
    /// something to find.
    pub fn pass_store_exists(&self) {
        let root = self.pass_store();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".gpg-id"),
            "safix fixture <fixture@example.invalid>\n",
        )
        .unwrap();
    }

    /// Put a record into the stubbed store without going through safix.
    ///
    /// The person's own entry, which is what every divergence and every
    /// round-trip fixture is. Two writes, and the split is the whole point of
    /// the stub having a layout of its own: the body goes into the spool, hex
    /// encoded, and the root the runtime is pointed at gets only a `<path>.gpg`
    /// name marker whose content is a sentence rather than the record. A
    /// runtime that read the tool's own file instead of asking the tool finds
    /// the sentence.
    pub fn pass_seed(&self, path: &str, body: &str) {
        self.pass_store_exists();
        let directory = self.pass_spool().join("store");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(path.replace('/', "%")), to_hex(body)).unwrap();

        let marker = self.pass_store().join(format!("{path}.gpg"));
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(
            marker,
            "this is the stub's name marker and never a record body\n",
        )
        .unwrap();
    }

    /// What the stubbed store holds for one entry, if it holds anything.
    ///
    /// The whole body, byte for byte: the value's own bytes and, where the
    /// mapping declares one, the trailing field block. Read out of the stub's
    /// own layout rather than the store's, which is the point of the stub
    /// having one.
    pub fn pass_holds(&self, path: &str) -> Option<String> {
        from_hex(
            &std::fs::read_to_string(self.pass_spool().join("store").join(path.replace('/', "%")))
                .ok()?,
        )
    }

    /// Every entry the stubbed store holds, in path order.
    pub fn pass_entries(&self) -> Vec<String> {
        let mut held: Vec<String> = std::fs::read_dir(self.pass_spool().join("store"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .map(|name| name.replace('%', "/"))
            .collect();
        held.sort();
        held
    }

    /// One of the stubbed store's record files, as lines.
    ///
    /// `argv`, `env` and `writes`. The environment is recorded whole, so a test
    /// asserting that the only variable safix added is the store's location
    /// reads everything rather than a filtered view.
    pub fn pass_recorded(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.pass_spool().join(name))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// The environment a pass run needs: the store's own command pointed at the
    /// stub, the store root inside the fixture's scratch directory, and the
    /// spool the stub records into.
    ///
    /// `PASSWORD_STORE_DIR` is set here as well as reaching each child through
    /// the transport, and the redundancy is deliberate: it is the variable
    /// [`refuse_a_real_store`]'s second half reads, so a test that built its
    /// environment any other way is refused before a process is spawned.
    pub fn pass_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_PASS".to_owned(), pass_stub().to_owned()),
            (
                "SAFIX_PASS_STUB_SPOOL".to_owned(),
                self.pass_spool().to_string_lossy().into_owned(),
            ),
            (
                "PASSWORD_STORE_DIR".to_owned(),
                self.pass_store().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Where the `bao` stub keeps its secrets and records its invocations.
    pub fn bao_spool(&self) -> PathBuf {
        self.work.join("bao-spool")
    }

    /// The environment an `OpenBao` run needs: `bao` pointed at the stub, and
    /// the spool it keeps its secrets in.
    pub fn openbao_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_OPENBAO".to_owned(), bao_stub().to_owned()),
            (
                "SAFIX_BAO_STUB_SPOOL".to_owned(),
                self.bao_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// The same for `HashiCorp` Vault, whose client the same stub answers for.
    pub fn hashicorp_vault_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_HASHICORP_VAULT".to_owned(), bao_stub().to_owned()),
            (
                "SAFIX_BAO_STUB_SPOOL".to_owned(),
                self.bao_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Put a secret in the `bao` stub as another writer would: its newest
    /// version, and that version's data.
    pub fn bao_seed(&self, path: &str, version: u64, data: &Value) {
        let file = self.bao_spool().join("kv").join(path.replace('/', "%"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        write_json(&file, &json!({ "version": version, "data": data }));
    }

    /// What the `bao` stub holds at a path, as `{version, data}`.
    pub fn bao_holds(&self, path: &str) -> Option<Value> {
        let file = self.bao_spool().join("kv").join(path.replace('/', "%"));
        Some(serde_json::from_str(&std::fs::read_to_string(file).ok()?).unwrap())
    }

    /// One of the `bao` stub's records, a line per invocation: `argv` or
    /// `writes`.
    pub fn bao_recorded(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.bao_spool().join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Where the `aws` stub keeps its secrets and parameters and records its
    /// invocations.
    pub fn aws_spool(&self) -> PathBuf {
        self.work.join("aws-spool")
    }

    /// The environment an AWS run needs: `aws` pointed at the stub, and the
    /// spool it keeps its store in.
    pub fn aws_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_AWS".to_owned(), aws_stub().to_owned()),
            (
                "SAFIX_AWS_STUB_SPOOL".to_owned(),
                self.aws_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Put a secret's versions, oldest first, in the `aws` stub as another
    /// writer would.
    pub fn aws_seed_secret(&self, name: &str, values: &[&str]) {
        let versions: Vec<Value> = values
            .iter()
            .enumerate()
            .map(|(index, value)| json!([format!("00000000-0000-4000-8000-{index:012}"), value]))
            .collect();
        let file = self.aws_spool().join("sm").join(name.replace('/', "%"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        write_json(&file, &json!({ "versions": versions }));
    }

    /// Put a parameter's history, oldest first, in the `aws` stub.
    pub fn aws_seed_parameter(&self, name: &str, kind: &str, history: &[&str]) {
        let file = self.aws_spool().join("ssm").join(name.replace('/', "%"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        write_json(&file, &json!({ "kind": kind, "history": history }));
    }

    /// Every value the `aws` stub holds for a secret (`sm`) or a parameter
    /// (`ssm`), oldest first.
    pub fn aws_holds(&self, kind: &str, name: &str) -> Vec<String> {
        let file = self.aws_spool().join(kind).join(name.replace('/', "%"));
        let Ok(text) = std::fs::read_to_string(file) else {
            return Vec::new();
        };
        let held: Value = serde_json::from_str(&text).unwrap();
        match kind {
            "sm" => held["versions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|version| version[1].as_str().unwrap().to_owned())
                .collect(),
            _ => held["history"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect(),
        }
    }

    /// One of the `aws` stub's records: `argv` or `writes`.
    pub fn aws_recorded(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.aws_spool().join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Where one cloud stub keeps its secrets and records its invocations.
    pub fn cloud_spool(&self, tool: &str) -> PathBuf {
        self.work.join(format!("{}-spool", tool.to_lowercase()))
    }

    /// The environment a cloud secret store run needs: the client pointed at
    /// its stub, and the spool the stub keeps its store in.
    pub fn cloud_env(&self, tool: &str) -> Vec<(String, String)> {
        vec![
            (format!("SAFIX_{tool}"), cloud_stub(tool).to_owned()),
            (
                format!("SAFIX_{tool}_STUB_SPOOL"),
                self.cloud_spool(tool).to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Put a secret's versions, oldest first, in a cloud stub as another writer
    /// would.
    pub fn cloud_seed(&self, tool: &str, name: &str, versions: &[&str]) {
        let secrets = self.cloud_spool(tool).join("secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        let versions: Vec<&[u8]> = versions.iter().map(|value| value.as_bytes()).collect();
        write_json(
            &secrets.join(name.to_ascii_lowercase().replace('/', "%")),
            &json!({ "name": name, "versions": versions }),
        );
    }

    /// Every version a cloud stub holds of a secret, oldest first, or none
    /// where it holds no secret by that name.
    pub fn cloud_holds(&self, tool: &str, name: &str) -> Option<Vec<String>> {
        let file = self
            .cloud_spool(tool)
            .join("secrets")
            .join(name.to_ascii_lowercase().replace('/', "%"));
        let held: Value = serde_json::from_slice(&std::fs::read(file).ok()?).unwrap();
        let versions: Vec<Vec<u8>> = serde_json::from_value(held["versions"].clone()).unwrap();
        Some(
            versions
                .into_iter()
                .map(|value| String::from_utf8(value).unwrap())
                .collect(),
        )
    }

    /// One of a cloud stub's records, a line per invocation: `argv` or
    /// `writes`.
    pub fn cloud_recorded(&self, tool: &str, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.cloud_spool(tool).join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Where the `doppler` stub keeps its config and records its invocations.
    pub fn doppler_spool(&self) -> PathBuf {
        self.work.join("doppler-spool")
    }

    /// The environment a Doppler run needs.
    pub fn doppler_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_DOPPLER".to_owned(), doppler_stub().to_owned()),
            (
                "SAFIX_DOPPLER_STUB_SPOOL".to_owned(),
                self.doppler_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Where the `infisical` stub keeps its folder and records its invocations.
    pub fn infisical_spool(&self) -> PathBuf {
        self.work.join("infisical-spool")
    }

    /// The environment an Infisical run needs, with a machine identity's token
    /// that is a fixture and no other token variable set.
    pub fn infisical_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_INFISICAL".to_owned(), infisical_stub().to_owned()),
            (
                "SAFIX_INFISICAL_STUB_SPOOL".to_owned(),
                self.infisical_spool().to_string_lossy().into_owned(),
            ),
            ("INFISICAL_TOKEN".to_owned(), "fixture-token".to_owned()),
            (
                "INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN".to_owned(),
                String::new(),
            ),
        ]
    }

    /// Where the `curl` stub keeps what each app and store holds, and records
    /// its invocations.
    pub fn curl_spool(&self) -> PathBuf {
        self.work.join("curl-spool")
    }

    /// The environment a run of a target reached through `curl` needs: `curl` pointed at the
    /// stub, the spool it keeps its secrets in, and a token that is a fixture
    /// in the variable the target has curl read.
    pub fn curl_env(&self, token: &str) -> Vec<(String, String)> {
        vec![
            ("SAFIX_CURL".to_owned(), curl_stub().to_owned()),
            (
                "SAFIX_CURL_STUB_SPOOL".to_owned(),
                self.curl_spool().to_string_lossy().into_owned(),
            ),
            (token.to_owned(), CURL_FIXTURE_TOKEN.to_owned()),
        ]
    }

    /// Give an app or a store in the `curl` stub these secrets, by name, as
    /// another writer would.
    pub fn curl_seed(&self, holder: &str, secrets: &Value) {
        let file = self
            .curl_spool()
            .join("held")
            .join(holder.replace('/', "%"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        write_json(&file, secrets);
    }

    /// Every secret an app or a store in the `curl` stub holds, by name.
    pub fn curl_holds(&self, holder: &str) -> Value {
        let file = self
            .curl_spool()
            .join("held")
            .join(holder.replace('/', "%"));
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
    }

    /// One of the `curl` stub's records: `argv`, `requests` or `scopes`.
    pub fn curl_recorded(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.curl_spool().join(name))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Declare one bitwarden mapping, as `flake.safix.lib.bitwarden` resolves
    /// it.
    ///
    /// The shape is the one `modules/flake/safix/default.nix` projects: the
    /// server once for the consumer, and one record per mapping carrying the
    /// attribute name it was declared under, its two sides, and the fields
    /// record the vault half declares. Built rather than pasted, so a field
    /// added on the nix side has to be added here too and the fixture cannot
    /// drift into answering an older schema.
    ///
    /// `folder` is `None` for the vault's root, which is where an item with no
    /// folder lives — the same two branches `bitwardenLib.itemPathOf` has.
    pub fn seed_bitwarden_mapping(
        &mut self,
        id: &str,
        mode: &str,
        safix: (&str, &str),
        folder: Option<&str>,
        item: &str,
        fields: serde_json::Value,
    ) {
        let (user, name) = safix;
        let mut side = serde_json::Map::new();
        side.insert(
            "folder".to_owned(),
            folder.map_or(Value::Null, |folder| json!(folder)),
        );
        side.insert("item".to_owned(), json!(item));
        side.insert("fields".to_owned(), fields);
        self.bitwarden["mappings"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id,
                "mode": mode,
                "safix": { "user": user, "name": name },
                "bitwarden": Value::Object(side),
            }));
        self.write_fixtures();
    }

    /// Declare the server every mapping of a bitwarden run is converged
    /// against.
    ///
    /// Declaring none is the ordinary case — the operator's own client already
    /// holds that configuration — so this is only what a fixture about the
    /// mismatch refusal calls.
    pub fn bitwarden_server_is(&mut self, server: &str) {
        self.bitwarden["server"] = json!(server);
        self.write_fixtures();
    }

    /// Where the stubbed client keeps its item store, its invocation spool and
    /// its counter.
    pub fn bitwarden_spool(&self) -> PathBuf {
        self.work.join("bw-spool")
    }

    /// The environment a bitwarden run needs: the client pointed at the stub,
    /// the spool it records into, a client data directory inside the fixture's
    /// own scratch, and the fixture's master password as a word the stub
    /// refuses to see in an argument vector or an environment.
    ///
    /// All four are read by [`refuse_a_real_vault`] or by the stub itself, so a
    /// test that built its environment any other way is refused before a
    /// process is spawned.
    pub fn bitwarden_env(&self) -> Vec<(String, String)> {
        self.bitwarden_env_forbidding(&[BW_FIXTURE_PASSWORD])
    }

    /// The same, with every fixture value the run must not put in an argument
    /// vector or an environment named as well.
    ///
    /// The stub fails the invocation that carries one, rather than recording it
    /// for a test to grep afterwards: a channel claim asserted by the
    /// instrument cannot be forgotten by a test that did not think to look.
    pub fn bitwarden_env_forbidding(&self, forbidden: &[&str]) -> Vec<(String, String)> {
        vec![
            ("SAFIX_BW".to_owned(), bw_stub().to_owned()),
            (
                "SAFIX_BW_STUB_SPOOL".to_owned(),
                self.bitwarden_spool().to_string_lossy().into_owned(),
            ),
            (
                "BITWARDENCLI_APPDATA_DIR".to_owned(),
                self.work.join("bw-appdata").to_string_lossy().into_owned(),
            ),
            ("SAFIX_BW_STUB_FORBIDDEN".to_owned(), forbidden.join(" ")),
        ]
    }

    /// Put an item into the stubbed client's store without going through
    /// safix.
    ///
    /// The person's own item, which is what every divergence and every
    /// round-trip fixture is. `document` carries the members a person put
    /// there — a `login`, a `totp`, custom fields, notes — and this splices the
    /// three the client itself answers with: the item's identifier, its name,
    /// and the folder it sits in. Spliced onto the front as text rather than
    /// merged through `serde_json`, because the stub reads its store textually
    /// and a member order that put a custom field's own `name` before the
    /// item's would make the stub answer with the wrong one.
    ///
    /// `document` must therefore carry no `id`, `name`, `folder` or `folderId`
    /// of its own; those are this function's to write.
    pub fn bitwarden_seed(&self, folder: Option<&str>, item: &str, document: &serde_json::Value) {
        let items = self.bitwarden_spool().join("items");
        std::fs::create_dir_all(&items).unwrap();
        let identifier = bitwarden_identifier(item);
        let mut head = format!(r#""id":"{identifier}","name":"{item}""#);
        match folder {
            Some(folder) => {
                use std::fmt::Write as _;
                let _ = write!(head, r#","folder":"{folder}","folderId":"{folder}-id""#);
            }
            None => head.push_str(r#","folderId":null"#),
        }
        let body = document.to_string();
        let members = body
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .trim();
        let record = if members.is_empty() {
            format!("{{{head}}}")
        } else {
            format!("{{{head},{members}}}")
        };
        std::fs::write(items.join(&identifier), record).unwrap();
    }

    /// What the stubbed client holds for one item, as the JSON it holds it as.
    ///
    /// Read out of the stub's own layout rather than a client's, which is the
    /// point of the stub having one: a real client keeps one `data.json` of
    /// encrypted ciphers, so a runtime that reached past the command would find
    /// nothing shaped like this.
    pub fn bitwarden_holds(&self, item: &str) -> Option<String> {
        std::fs::read_to_string(
            self.bitwarden_spool()
                .join("items")
                .join(bitwarden_identifier(item)),
        )
        .ok()
    }

    /// Every invocation the stubbed client recorded, whole, in invocation
    /// order.
    ///
    /// Each record is the three channels a credential could travel — `argv:`,
    /// `env:` and `stdin:` — one line each, so a test can assert the order of a
    /// run as well as its content.
    pub fn bitwarden_records(&self) -> Vec<String> {
        let spool = self.bitwarden_spool();
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&spool)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("invocation-"))
            })
            .collect();
        paths.sort();
        paths
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect()
    }

    /// Every invocation's argument vector, in invocation order.
    ///
    /// The subcommand a record names is the first word of this without the
    /// leading `--nointeraction`, which is what the spool-order assertions read.
    pub fn bitwarden_invocations(&self) -> Vec<String> {
        self.bitwarden_records()
            .iter()
            .filter_map(|record| {
                record
                    .lines()
                    .find_map(|line| line.strip_prefix("argv: "))
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Declare one 1password mapping, as `flake.safix.lib.onepassword` resolves
    /// it.
    ///
    /// The shape is the one `modules/flake/safix/default.nix` projects: the
    /// account once for the consumer, and one record per mapping carrying the
    /// attribute name it was declared under, its two sides, and the fields
    /// record the 1Password half declares. Built rather than pasted, so a field
    /// added on the nix side has to be added here too and the fixture cannot
    /// drift into answering an older schema.
    ///
    /// `fields` is the record itself, and it is always emitted, because
    /// `OpSide` carries no serde default for it.
    pub fn seed_onepassword_mapping(
        &mut self,
        id: &str,
        mode: &str,
        safix: (&str, &str),
        vault: &str,
        item: &str,
        fields: serde_json::Value,
    ) {
        let (user, name) = safix;
        let mut side = serde_json::Map::new();
        side.insert("vault".to_owned(), json!(vault));
        side.insert("item".to_owned(), json!(item));
        side.insert("fields".to_owned(), fields);
        self.onepassword["mappings"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id,
                "mode": mode,
                "safix": { "user": user, "name": name },
                "onepassword": Value::Object(side),
            }));
        self.write_fixtures();
    }

    pub fn accept_passkey_replacement(&mut self, id: &str) {
        let mapping = self.onepassword["mappings"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|mapping| mapping["id"] == id)
            .unwrap();
        mapping["onepassword"]["replacesPasskey"] = json!(true);
        self.write_fixtures();
    }

    /// Declare one mapping on a store target added since the first four, in
    /// the uniform shape `modules/flake/safix/default.nix` projects under
    /// `flake.safix.lib.stores.<target>`: `store` is the target's own address
    /// record and `fields` the fields record, `json!({})` for none.
    pub fn seed_store_mapping(
        &mut self,
        target: &str,
        id: &str,
        mode: &str,
        safix: (&str, &str),
        store: &serde_json::Value,
        fields: &serde_json::Value,
    ) {
        let (user, name) = safix;
        let declared = self.stores.as_object_mut().unwrap();
        let entry = declared
            .entry(target.to_owned())
            .or_insert_with(|| json!({ "settings": {}, "mappings": [] }));
        entry["mappings"].as_array_mut().unwrap().push(json!({
            "id": id,
            "mode": mode,
            "safix": { "user": user, "name": name },
            "fields": fields,
            "store": store,
        }));
        self.write_fixtures();
    }

    /// Declare nothing for a store target again.
    pub fn forget_store(&mut self, target: &str) {
        self.stores.as_object_mut().unwrap().remove(target);
        self.write_fixtures();
    }

    /// Declare a store target's own settings, in its own shape.
    pub fn store_settings_are(&mut self, target: &str, settings: serde_json::Value) {
        let declared = self.stores.as_object_mut().unwrap();
        let entry = declared
            .entry(target.to_owned())
            .or_insert_with(|| json!({ "settings": {}, "mappings": [] }));
        entry["settings"] = settings;
        self.write_fixtures();
    }

    /// Declare the account every invocation of a 1password run names.
    pub fn onepassword_account_is(&mut self, account: &str) {
        self.onepassword["account"] = json!(account);
        self.write_fixtures();
    }

    /// Where the stubbed `op` keeps its store, its spool and its switches.
    pub fn onepassword_spool(&self) -> PathBuf {
        self.work.join("op-spool")
    }

    /// The environment a 1password run needs: the command pointed at the stub,
    /// the spool it records into, and a service-account token that is a fixture.
    ///
    /// `OP_ACCOUNT` is deliberately not set. An undeclared account is a working
    /// configuration for this target, and a variable naming one of the
    /// operator's own would be the suite reaching a real account by inheritance
    /// — which is exactly what [`refuse_a_real_onepassword`] refuses.
    pub fn onepassword_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_OP".to_owned(), op_stub().to_owned()),
            (
                "SAFIX_OP_STUB_SPOOL".to_owned(),
                self.onepassword_spool().to_string_lossy().into_owned(),
            ),
            (
                "OP_SERVICE_ACCOUNT_TOKEN".to_owned(),
                OP_FIXTURE_TOKEN.to_owned(),
            ),
        ]
    }

    /// What the stubbed `op` holds for one item, if it holds anything.
    ///
    /// Read out of the stub's own layout rather than the service's, which is
    /// the point of the stub having one: the service has no filesystem at all,
    /// so a runtime that reached past the command would find a directory of hex
    /// names holding hex bytes.
    pub fn onepassword_holds(&self, vault: &str, item: &str) -> Option<String> {
        let held = std::fs::read_to_string(self.onepassword_path(vault, item)).ok()?;
        from_hex(&held)
    }

    pub fn onepassword_path(&self, vault: &str, item: &str) -> PathBuf {
        self.onepassword_spool()
            .join("store")
            .join(to_hex(vault))
            .join(format!("{}.item", to_hex(item)))
    }

    /// Where the stubbed `lpass` keeps its accounts, its spool and its
    /// switches.
    pub fn lastpass_spool(&self) -> PathBuf {
        self.work.join("lpass-spool")
    }

    /// The environment a lastpass run needs: the command pointed at the stub
    /// and the spool it records into, which this creates.
    pub fn lastpass_env(&self) -> Vec<(String, String)> {
        std::fs::create_dir_all(self.lastpass_spool()).unwrap();
        vec![
            ("SAFIX_LPASS".to_owned(), lpass_stub().to_owned()),
            (
                "SAFIX_LPASS_STUB_SPOOL".to_owned(),
                self.lastpass_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Every account the stubbed `lpass` holds, by id, as `show --json` would
    /// print each one's columns.
    pub fn lastpass_accounts(&self) -> serde_json::Map<String, Value> {
        std::fs::read_to_string(self.lastpass_spool().join("accounts.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// The one account the stubbed `lpass` holds under a full name.
    pub fn lastpass_account(&self, fullname: &str) -> Option<Value> {
        self.lastpass_accounts()
            .into_iter()
            .map(|(_, account)| account)
            .find(|account| account["fullname"] == json!(fullname))
    }

    /// Put an account into the stubbed `lpass` without going through safix:
    /// the person's own account, under an id of the test's choosing.
    pub fn lastpass_has(&self, id: &str, fullname: &str, password: &str) {
        std::fs::create_dir_all(self.lastpass_spool()).unwrap();
        let mut accounts = self.lastpass_accounts();
        let (group, name) = fullname.rsplit_once('/').unwrap_or(("", fullname));
        accounts.insert(
            id.to_owned(),
            json!({
                "id": id, "name": name, "fullname": fullname, "group": group,
                "username": "", "password": password, "url": "", "note": "",
            }),
        );
        std::fs::write(
            self.lastpass_spool().join("accounts.json"),
            serde_json::to_string_pretty(&accounts).unwrap(),
        )
        .unwrap();
    }

    /// Where the stubbed `dcli` keeps its credentials and its spool.
    pub fn dashlane_spool(&self) -> PathBuf {
        self.work.join("dcli-spool")
    }

    /// The environment a dashlane run needs: the command pointed at the stub
    /// and the spool it records into, which this creates.
    pub fn dashlane_env(&self) -> Vec<(String, String)> {
        std::fs::create_dir_all(self.dashlane_spool()).unwrap();
        vec![
            ("SAFIX_DCLI".to_owned(), dcli_stub().to_owned()),
            (
                "SAFIX_DCLI_STUB_SPOOL".to_owned(),
                self.dashlane_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// One file the stubbed `dcli` recorded into, or the empty string.
    pub fn dashlane_recorded(&self, file: &str) -> String {
        std::fs::read_to_string(self.dashlane_spool().join(file)).unwrap_or_default()
    }

    /// Where the stubbed `pass-cli` keeps its vaults and its spool.
    pub fn protonpass_spool(&self) -> PathBuf {
        self.work.join("protonpass-spool")
    }

    /// The environment a protonpass run needs: the command pointed at the
    /// stub and the spool it records into, which this creates.
    pub fn protonpass_env(&self) -> Vec<(String, String)> {
        std::fs::create_dir_all(self.protonpass_spool()).unwrap();
        vec![
            ("SAFIX_PROTON_PASS".to_owned(), protonpass_stub().to_owned()),
            (
                "SAFIX_PROTON_PASS_STUB_SPOOL".to_owned(),
                self.protonpass_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Every vault the stubbed `pass-cli` holds, each a list of items.
    pub fn protonpass_vaults(&self) -> serde_json::Map<String, Value> {
        std::fs::read_to_string(self.protonpass_spool().join("vaults.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// Replace what the stubbed `pass-cli` holds: vault name to items.
    pub fn protonpass_holds(&self, vaults: &Value) {
        std::fs::create_dir_all(self.protonpass_spool()).unwrap();
        std::fs::write(
            self.protonpass_spool().join("vaults.json"),
            serde_json::to_string_pretty(vaults).unwrap(),
        )
        .unwrap();
    }

    /// One file the stubbed `pass-cli` recorded into, or the empty string.
    pub fn protonpass_recorded(&self, file: &str) -> String {
        std::fs::read_to_string(self.protonpass_spool().join(file)).unwrap_or_default()
    }

    /// The environment a run against one of the read-only managers needs: the
    /// command pointed at its stub, and the spool it records into, which this
    /// creates and [`Fixture::manager_spool`] names.
    pub fn manager_env(&self, target: &str) -> Vec<(String, String)> {
        let (_, variable, stub) = manager_stubs()
            .into_iter()
            .find(|(word, ..)| *word == target)
            .unwrap_or_else(|| panic!("{target} is no password-manager target"));
        std::fs::create_dir_all(self.manager_spool(target)).unwrap();
        vec![
            (variable.to_owned(), stub.to_owned()),
            (
                format!("{variable}_STUB_SPOOL"),
                self.manager_spool(target).to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Where one stubbed manager keeps what it holds and what it recorded.
    pub fn manager_spool(&self, target: &str) -> PathBuf {
        self.work.join(format!("{target}-spool"))
    }

    /// Put `held` into one stubbed manager, as the file it reads.
    pub fn manager_holds(&self, target: &str, file: &str, held: &Value) {
        std::fs::create_dir_all(self.manager_spool(target)).unwrap();
        std::fs::write(self.manager_spool(target).join(file), held.to_string()).unwrap();
    }

    /// One file a stubbed manager recorded into, or the empty string.
    pub fn manager_recorded(&self, target: &str, file: &str) -> String {
        std::fs::read_to_string(self.manager_spool(target).join(file)).unwrap_or_default()
    }

    /// One file the stubbed `lpass` recorded into, or the empty string.
    pub fn lastpass_recorded(&self, file: &str) -> String {
        std::fs::read_to_string(self.lastpass_spool().join(file)).unwrap_or_default()
    }

    /// Put an item into the stubbed `op` without going through safix.
    ///
    /// The person's own item, which is what every divergence and every
    /// round-trip fixture is: the JSON is stored exactly as given, so a test
    /// can seed custom fields and sections independently of the transport.
    pub fn onepassword_seed_item(&self, vault: &str, item: &str, document: &serde_json::Value) {
        let path = self.onepassword_path(vault, item);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, to_hex(&document.to_string())).unwrap();
    }

    /// One of the stubbed `op`'s record files, as lines.
    ///
    /// `argv`, `env`, `stdin` and `exit`, one line per invocation each.
    pub fn onepassword_recorded(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.onepassword_spool().join(name))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Where the stubbed clan keeps its store, its spool and its switches.
    pub fn clan_spool(&self) -> PathBuf {
        self.work.join("clan-spool")
    }

    /// What the stubbed clan holds for one var, if it holds anything.
    ///
    /// Read out of the stub's own layout rather than clan's, which is the point
    /// of the stub having one: a runtime that reached past the command would
    /// find nothing here, because there is nothing shaped like clan's store to
    /// find.
    pub fn clan_holds(&self, machine: &str, id: &str) -> Option<String> {
        let text = std::fs::read_to_string(
            self.clan_spool()
                .join("store")
                .join(machine)
                .join(id.replace('/', "%")),
        )
        .ok()?;
        from_hex(&text)
    }

    /// Put a value into the stubbed clan without going through safix.
    pub fn clan_seed(&self, machine: &str, id: &str, value: &str) {
        let directory = self.clan_spool().join("store").join(machine);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(id.replace('/', "%")), to_hex(value)).unwrap();
    }

    /// One line of what the stubbed clan recorded, or the empty string.
    pub fn clan_recorded(&self, name: &str) -> String {
        std::fs::read_to_string(self.clan_spool().join(name)).unwrap_or_default()
    }

    /// How many times clan was asked to write.
    ///
    /// The number convergence is a claim about. clan's write is unconditional
    /// and commits what it wrote, so "the second run changed nothing" is only
    /// true if this does not move.
    pub fn clan_writes(&self) -> u64 {
        self.clan_recorded("writes").trim().parse().unwrap_or(0)
    }

    /// Where the card stubs record what they were handed.
    pub fn card_spool(&self) -> PathBuf {
        self.work.join("card-spool")
    }

    /// One line of what a card stub recorded, or the empty string.
    pub fn card_recorded(&self, name: &str) -> String {
        std::fs::read_to_string(self.card_spool().join(name)).unwrap_or_default()
    }

    /// What a store stub holds under one name, if it holds anything.
    pub fn card_holds(&self, name: &str) -> Option<String> {
        from_hex(&std::fs::read_to_string(self.card_spool().join(name)).ok()?)
    }

    /// The environment an enrollment run needs: every tool pointed at the card
    /// stub, and the spool they all record into.
    ///
    /// Four variables rather than one, because the runtime reaches each tool by
    /// its own override and a single one would let a rename go unnoticed.
    pub fn card_env(&self) -> Vec<(String, String)> {
        let stub = card_stub().to_owned();
        vec![
            ("SAFIX_YKMAN".to_owned(), stub.clone()),
            ("SAFIX_AGE_PLUGIN_YUBIKEY".to_owned(), stub.clone()),
            ("SAFIX_SECRET_TOOL".to_owned(), stub.clone()),
            ("SAFIX_KEEPASSXC_CLI".to_owned(), stub),
            (
                "SAFIX_CARD_STUB_SPOOL".to_owned(),
                self.card_spool().to_string_lossy().into_owned(),
            ),
            // Named rather than left to $HOME/.config, so a test can read what
            // enrollment appended without depending on where sops looks. It is
            // the same variable `safix keygen` honours, and enrollment appends to
            // the same file for the same reason: the card's stub and the software
            // identities are peers.
            (
                "SAFIX_AGE_KEY_FILE".to_owned(),
                self.card_identity_file().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// The identity file an enrollment run appends the card's stub to.
    pub fn card_identity_file(&self) -> PathBuf {
        self.work.join("card-keys.txt")
    }

    /// What that file holds, or the empty string when nothing wrote it.
    pub fn card_identity(&self) -> String {
        std::fs::read_to_string(self.card_identity_file()).unwrap_or_default()
    }

    /// The environment a bridge run needs: the stubbed clan, and its spool.
    pub fn clan_env(&self) -> Vec<(String, String)> {
        vec![
            ("SAFIX_CLAN".to_owned(), clan_stub().to_owned()),
            (
                "SAFIX_CLAN_STUB_SPOOL".to_owned(),
                self.clan_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// Where the transport stub records every role it played.
    pub fn transport_spool(&self) -> PathBuf {
        self.work.join("transport-spool")
    }

    /// The environment an upload run needs: `ssh-keygen`, `ssh-to-age`,
    /// `ssh-keyscan` and `ssh` each pointed at the transport stub, and the
    /// spool it all records into.
    ///
    /// Four variables rather than one, for the reason [`Fixture::card_env`]
    /// has four: the runtime reaches each tool by its own override, and a
    /// single one would let a rename of any of them go unnoticed.
    pub fn transport_env(&self) -> Vec<(String, String)> {
        let stub = transport_stub().to_owned();
        vec![
            ("SAFIX_SSH_KEYGEN".to_owned(), stub.clone()),
            ("SAFIX_SSH_TO_AGE".to_owned(), stub.clone()),
            ("SAFIX_SSH_KEYSCAN".to_owned(), stub.clone()),
            ("SAFIX_SSH".to_owned(), stub),
            (
                "SAFIX_TRANSPORT_STUB_SPOOL".to_owned(),
                self.transport_spool().to_string_lossy().into_owned(),
            ),
        ]
    }

    /// One file the transport stub recorded, or the empty string.
    pub fn transport_recorded(&self, name: &str) -> String {
        std::fs::read_to_string(self.transport_spool().join(name)).unwrap_or_default()
    }

    /// Every role the transport stub played, in the order it played them —
    /// `ssh-keygen`, `ssh-to-age`, `ssh-keyscan` or `ssh` — one per line.
    ///
    /// What the no-network and no-write-session claims are asserted against: a
    /// `--directory` run's list holds no `ssh-keyscan` and no `ssh`, and a
    /// matching remote probe's holds no `ssh` at all.
    pub fn transport_invocations(&self) -> Vec<String> {
        self.transport_recorded("roles")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The placements as the modules emit them with this fixture's vault.
    fn vault_placements(&self) -> Value {
        let mut placements = self.placements.clone();
        for held in placements
            .as_object_mut()
            .into_iter()
            .flat_map(serde_json::Map::values_mut)
            .filter_map(Value::as_object_mut)
        {
            for placement in held.values_mut() {
                *placement = vault_placement(placement);
            }
        }
        placements
    }

    /// The audiences as the modules emit them with this fixture's vault:
    /// `documentAudiencesIn` in `modules/flake/safix/resolve.nix`.
    ///
    /// `checks.safix-vault-fixtures` holds this and [`vault_placement`] to the
    /// modules' own answer over the fleet a new fixture declares.
    fn vault_audiences(&self) -> Value {
        let shared: std::collections::BTreeSet<&str> = self
            .placements
            .as_object()
            .into_iter()
            .flat_map(serde_json::Map::values)
            .filter_map(Value::as_object)
            .flat_map(serde_json::Map::values)
            .filter(|placement| placement["shared"] == json!(true))
            .filter_map(|placement| {
                placement["logicalKey"]
                    .as_str()
                    .or_else(|| placement["key"].as_str())
            })
            .filter(|key| !key.is_empty())
            .collect();
        let mut audiences = serde_json::Map::new();
        for (file, row) in self.audiences.as_object().into_iter().flatten() {
            let mut row = row.clone();
            let format = row["format"].as_str().unwrap_or("yaml").to_owned();
            row["format"] = json!(format);
            row["dir"] = json!("secrets");
            row["legacy"] = json!(false);
            row["sharedKeys"] = if format == "yaml" {
                shared
                    .iter()
                    .map(|key| ((*key).to_owned(), json!(vault_key(file, key))))
                    .collect::<serde_json::Map<_, _>>()
                    .into()
            } else {
                json!({})
            };
            audiences.insert(vault_file(file), row);
        }
        Value::Object(audiences)
    }

    /// `renderVaultRules` in `modules/flake/safix/policy.nix`, over this
    /// fixture's audiences.
    fn implied_vault_rules(&self) -> String {
        let rules: Vec<(String, Vec<&str>)> = self
            .audiences
            .as_object()
            .into_iter()
            .flatten()
            .map(|(file, row)| {
                let recipients = row["recipients"].as_array().into_iter().flatten();
                (
                    vault_file(file),
                    recipients.filter_map(Value::as_str).collect(),
                )
            })
            .collect();
        vault_rules_text(&rules)
    }

    /// Write every fixture document the stubbed evaluator answers with.
    ///
    /// `governedFiles` is computed here from the audiences and the extras, as
    /// `modules/flake/safix/default.nix` computes it, so a test that names an
    /// extra changes all three of `required`, `extra` and `managed` the way an
    /// evaluation would.
    fn write_fixtures(&self) {
        let (placements, audiences) = if self.vault.is_some() {
            (self.vault_placements(), self.vault_audiences())
        } else {
            (self.placements.clone(), self.audiences.clone())
        };
        let required: Vec<&String> = audiences
            .as_object()
            .unwrap()
            .keys()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut managed: Vec<String> = required.iter().map(|file| (*file).clone()).collect();
        for extra in &self.extras {
            if !managed.contains(extra) {
                managed.push(extra.clone());
            }
        }
        managed.sort();

        // The fixture's encrypted root is the default one every placement here
        // names; with a vault declared it is the vault's `secrets` bucket, and
        // the default root is where readable-layout documents wait to move.
        let (encrypted_root, readable_root) = if self.vault.is_some() {
            ("secrets", Some("secrets/safix"))
        } else {
            ("secrets/safix", None)
        };
        let governed = json!({
            "required": required,
            "extra": self.extras,
            "managed": managed,
            "encryptedRoot": encrypted_root,
            "readableRoot": readable_root,
            "publicRoot": if self.vault.is_some() { "public" } else { "public/safix" },
            "recordsRoot": if self.vault.is_some() { "state" } else { "state/safix/definitions" },
        });

        write_json(&self.work.join("placements.json"), &placements);
        write_json(&self.work.join("audiences.json"), &audiences);
        write_json(&self.work.join("genplan.json"), &self.genplan);
        write_json(&self.work.join("bridge.json"), &self.bridge);
        write_json(&self.work.join("keepassxc.json"), &self.keepassxc);
        write_json(&self.work.join("pass.json"), &self.pass);
        write_json(&self.work.join("bitwarden.json"), &self.bitwarden);
        write_json(&self.work.join("onepassword.json"), &self.onepassword);
        write_json(&self.work.join("stores.json"), &self.stores);
        write_json(&self.work.join("recipients.json"), &self.subjects);
        write_json(&self.work.join("subjects-lib.json"), &self.subject_records);
        write_json(&self.work.join("governed.json"), &governed);
        write_json(
            &self.work.join("vault-declared.json"),
            &json!(self.vault.is_some()),
        );
        // The disposable creation rules: `null` with no vault, and with one
        // the text a test chose or else the one its audiences imply.
        let rules = self.vault.as_ref().map(|_| {
            self.vault_rules
                .clone()
                .unwrap_or_else(|| self.implied_vault_rules())
        });
        write_json(&self.work.join("vault-rules.json"), &json!(rules));
        // The declaring flake's lock nodes the lock-bump disclosure searches —
        // empty by default, which is the lock file naming no matching input.
        let mut lock_nodes = serde_json::Map::new();
        for (name, path) in &self.flake_lock_nodes {
            lock_nodes.insert(
                name.clone(),
                json!({ "locked": { "path": path.display().to_string() } }),
            );
        }
        write_json(
            &self.work.join("flake-metadata.json"),
            &json!({ "locks": { "nodes": Value::Object(lock_nodes) } }),
        );

        // The subject name space, derived here the way `resolve.nix` derives it:
        // every declared person, every declared group, and every organization the
        // delegation names. A fixture that maintained it by hand could declare a
        // group whose members the name space does not carry, which is a fleet
        // evaluation refuses and so a state the runtime never meets.
        let mut subjects: Vec<String> = self
            .placements
            .as_object()
            .map(|held| held.keys().cloned().collect())
            .unwrap_or_default();
        for named in [&self.delegation["groups"], &self.delegation["managers"]] {
            if let Some(declared) = named.as_object() {
                subjects.extend(declared.keys().cloned());
            }
        }
        subjects.sort();
        subjects.dedup();

        let mut delegation = self.delegation.clone();
        delegation["subjects"] = json!(subjects);
        write_json(&self.work.join("delegation.json"), &delegation);
        write_json(&self.work.join("rotation.json"), &self.rotation);
        if !self.work.join("hook.json").exists() {
            self.set_hook(None);
        }
        if !self.work.join("enroll-hook.json").exists() {
            self.set_enroll_hook(None);
        }
    }

    // ── driving the command ────────────────────────────────────────────────

    /// One invocation, with nothing on standard input.
    pub fn run(&self, arguments: &[&str]) -> Run {
        self.invoke(safix(), arguments, None, Reporter::Plain, &[])
    }

    /// One invocation, with the given bytes on standard input.
    pub fn run_with(&self, arguments: &[&str], stdin: &str) -> Run {
        self.invoke(safix(), arguments, Some(stdin), Reporter::Plain, &[])
    }

    /// One invocation under the graphical reporter, which is where a refusal's
    /// code is rendered.
    pub fn run_graphical(&self, arguments: &[&str]) -> Run {
        self.invoke(safix(), arguments, None, Reporter::Graphical, &[])
    }

    /// One invocation under the graphical reporter, with standard input.
    pub fn run_graphical_with(&self, arguments: &[&str], stdin: &str) -> Run {
        self.invoke(safix(), arguments, Some(stdin), Reporter::Graphical, &[])
    }

    /// One invocation with something in its environment the fixture does not
    /// set — a backend that fails, a temporary directory of its own.
    pub fn run_env(&self, arguments: &[&str], stdin: Option<&str>, extra: &[(&str, &str)]) -> Run {
        self.invoke(safix(), arguments, stdin, Reporter::Plain, extra)
    }

    /// One invocation whose standard input and standard error are a terminal.
    ///
    /// `safix enroll` refuses without one, and that refusal is a real property
    /// rather than a thing to be switched off for the suite: a card has to be
    /// touched and somebody has to be told when. So the runs that are meant to
    /// get past it are given a pseudo-terminal, and the one that is meant to be
    /// refused goes through [`Fixture::run_env`], which gives it pipes.
    ///
    /// Standard output stays a pipe, which is what lets a test say that a value
    /// did not reach it: on a terminal both streams are one and the claim could
    /// not be made. `feed` is written to the terminal after the child is running,
    /// which is how a prompt the run makes of the operator is answered.
    pub fn run_on_terminal(&self, arguments: &[&str], feed: &str, extra: &[(&str, &str)]) -> Run {
        self.on_terminal(arguments, feed, extra, Session::Shared)
    }

    /// The same, in a session of its own.
    ///
    /// `safix sync` refuses without a terminal and reads the database's password
    /// from `/dev/tty` when that opens, so a run on a developer's machine would
    /// ask *their* terminal for it and wait. Detaching leaves the run with no
    /// controlling terminal, so `/dev/tty` does not open and the prompt falls back
    /// to standard input — which is the pseudo-terminal this allocates, and is
    /// what the feed answers. In a build sandbox there is no controlling terminal
    /// to begin with and this is the same run.
    pub fn run_sync(&self, arguments: &[&str], feed: &str, extra: &[(&str, &str)]) -> Run {
        self.on_terminal(arguments, feed, extra, Session::Detached)
    }

    /// The same, with the run leading a session of its own and holding no
    /// controlling terminal.
    ///
    /// Which is how a service manager, a CI runner or `setsid` starts a
    /// program, and the one arrangement in which a terminal the run opens can
    /// become its controlling terminal — and hang it up when it closes. The run
    /// is spawned as no group's leader, so `setsid` makes the session in place
    /// and execs the runtime as the process spawned here.
    pub fn run_leading_a_session(
        &self,
        arguments: &[&str],
        feed: &str,
        extra: &[(&str, &str)],
    ) -> Run {
        self.on_terminal(arguments, feed, extra, Session::Leading)
    }

    /// The same, with the run leading a session whose controlling terminal is
    /// the pseudo-terminal this allocates: the operator's terminal, as `/dev/tty`
    /// opens it for the run and for anything the run leaves in its session.
    /// Any lines in `feed` are typed and echoed before the run takes echo off.
    pub fn run_with_a_controlling_terminal(
        &self,
        arguments: &[&str],
        feed: &str,
        extra: &[(&str, &str)],
    ) -> Run {
        self.on_terminal(arguments, feed, extra, Session::Controlled)
    }

    /// Answer after the terminal's input queue has been flushed, never in advance.
    pub fn approve_once(&self, arguments: &[&str], extra: &[(&str, &str)]) -> Run {
        self.on_terminal(arguments, "yes\n", extra, Session::Review)
    }

    pub fn dialogue(
        &self,
        arguments: &[&str],
        answers: &[(&str, &str)],
        extra: &[(&str, &str)],
    ) -> Run {
        self.on_terminal(arguments, "", extra, Session::Dialogue(answers))
    }

    /// Losing the master end of a controlling terminal, as when an SSH client disconnects.
    pub fn disconnect_at_value_prompt(&self, arguments: &[&str], extra: &[(&str, &str)]) {
        let terminal = Pty::open();
        let mut command = claiming_the_terminal();
        command.arg(safix()).args(arguments);
        self.environment(&mut command, Reporter::Plain);
        for (name, value) in extra {
            command.env(name, value);
        }
        let mut child = command
            .stdin(Stdio::from(terminal.slave))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(command);
        let (drawn, reader) = Drawn::read_from(child.stderr.take().unwrap().into());
        let asked = drawn.wait_for("  value: ", 0);
        drop(terminal.master);
        let status = child.wait().unwrap();
        reader.join().unwrap();
        assert!(
            asked && !status.success(),
            "the connection must break at the prompt"
        );
    }

    fn on_terminal(
        &self,
        arguments: &[&str],
        feed: &str,
        extra: &[(&str, &str)],
        session: Session<'_>,
    ) -> Run {
        use rustix::pty::ptsname;

        refuse_a_real_card(arguments, extra);
        refuse_a_real_database(self, arguments, extra);
        refuse_a_real_store(self, arguments, extra);
        refuse_a_real_vault(self, arguments, extra);
        refuse_a_real_onepassword(self, arguments, extra);
        refuse_a_real_keyring(self, arguments, extra);
        refuse_a_real_manager(self, arguments, extra);
        refuse_a_real_tool(self, arguments, extra);
        refuse_a_real_secret_server(self, arguments, extra);
        let master = terminal_master();
        let name = ptsname(&master, Vec::new()).expect("the pair has no name");
        let slave = open_without_claiming(Path::new(&*String::from_utf8_lossy(name.as_bytes())));

        let mut command = match (session, detached()) {
            (Session::Leading, _) => {
                let mut command = confined(session_of_its_own());
                command.arg(safix());
                command
            }
            (Session::Controlled | Session::Review | Session::Dialogue(_), _) => {
                let mut command = claiming_the_terminal();
                command.arg(safix());
                command
            }
            (Session::Detached, Some(setsid)) => {
                let mut command = confined(setsid);
                command.arg("-w").arg(safix());
                command
            }
            _ => confined(safix()),
        };
        command.args(acknowledged(arguments));
        self.environment(&mut command, Reporter::Plain);
        for (variable, value) in extra {
            command.env(variable, value);
        }
        command
            .stdin(Stdio::from(
                slave.try_clone().expect("the slave cannot be duplicated"),
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::from(slave));
        let (drawn, reader) = Drawn::read_from(master.try_clone().unwrap());
        let mut terminal = std::fs::File::from(master);
        let typed_ahead = matches!(session, Session::Controlled) && !feed.is_empty();
        if typed_ahead {
            terminal
                .write_all(feed.as_bytes())
                .expect("cannot type ahead");
            assert!(
                drawn.wait_for(&feed.replace('\n', "\r\n"), 0),
                "the terminal did not echo the typed lines before startup"
            );
        }
        let mut child = command.spawn().expect("could not spawn the command");
        drop(command);
        if let Session::Dialogue(answers) = session {
            let mut from = 0;
            for (prompt, answer) in answers {
                assert!(drawn.wait_for(prompt, from), "missing question: {prompt}");
                from = drawn.len();
                writeln!(terminal, "{answer}").unwrap();
            }
        } else if matches!(session, Session::Review) {
            if drawn.wait_for_review(&mut child, 0) {
                let from = drawn.len();
                terminal.write_all(feed.as_bytes()).unwrap();
                if drawn.wait_for_review(&mut child, from) {
                    terminal.write_all(b"no\n").unwrap();
                }
            }
        } else if !typed_ahead && !feed.is_empty() {
            terminal
                .write_all(feed.as_bytes())
                .expect("the feed cannot be written");
            terminal.flush().expect("the feed cannot be flushed");
        }

        // Drained on a thread of its own, because a run that fills the terminal's
        // buffer while this process waits for it to exit is a deadlock rather than
        // a failure. The read ends when the child does — `command` is dropped
        // first so the only descriptions of the slave left are the child's.

        let output = child
            .wait_with_output()
            .expect("the command did not finish");
        drop(terminal);
        reader.join().expect("the terminal reader failed");
        let seen = drawn.take();

        Run {
            code: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&seen).into_owned(),
        }
    }

    /// One invocation under the graphical reporter with an environment of its
    /// own, which is how a staging drill reads the code of a refusal only a
    /// disk-backed mount produces.
    pub fn run_graphical_env(&self, arguments: &[&str], extra: &[(&str, &str)]) -> Run {
        self.invoke(safix(), arguments, None, Reporter::Graphical, extra)
    }

    /// A disk-backed directory this fixture's runs alone write into, where the
    /// machine has one.
    ///
    /// The disk-backed counterpart of [`Fixture::staging_dir`], and it exists
    /// for the same reason. The drills that refuse disk staging used to point at
    /// whichever disk-backed directory the candidate search returned first —
    /// `/tmp`, the checkout — and then assert that no staging root was left
    /// under it. Two of those drills running at once each saw the other's root
    /// in flight and read it as its own residue, which is a suite that fails on
    /// a schedule rather than on a defect.
    ///
    /// Scoped here, the residue claim is the strong one again: after this run,
    /// this directory holds no staging root, and nothing else was ever going to
    /// put one there.
    ///
    /// `None` where every candidate is memory-backed — a build sandbox whose
    /// whole tree is a tmpfs is one — which is the same condition under which
    /// [`disk_backed_directory`] finds nothing, so a drill handed `None` here is
    /// a drill with nothing to point at either way.
    pub fn disk_staging_dir(&self) -> Option<&Path> {
        self.disk_staging.as_deref()
    }

    /// The directory every run of this fixture stages plaintext in.
    ///
    /// A tmpfs directory belonging to this fixture alone, named to every run
    /// through `SAFIX_STAGING_DIR` — which *replaces* the conventional
    /// candidates rather than preceding them, so a run of this fixture cannot
    /// stage anywhere else.
    ///
    /// This is what makes the residue assertions mean something under
    /// concurrency. They used to snapshot `/dev/shm` and `/run/user`, which are
    /// shared with every other test in this binary and with everything else the
    /// machine is running: a root another test held in flight was
    /// indistinguishable from residue this run left, so the assertions were
    /// written as a before-and-after comparison — and a comparison against a
    /// baseline that is itself moving is a comparison that passes for the wrong
    /// reason as often as it fails for one. Scoped here, the claim is the strong
    /// one: after the run, this directory is empty.
    pub fn staging_dir(&self) -> PathBuf {
        self.work.join("staging")
    }

    /// Every staging root this fixture's runs left behind.
    ///
    /// Named by the prefix `staging.rs` gives them, and looked for only where
    /// this fixture's runs can put them — see [`Fixture::staging_dir`].
    pub fn staging_roots(&self) -> Vec<PathBuf> {
        let mut found = roots_under(&self.staging_dir());
        found.sort();
        found
    }

    /// Every staging root directly under a directory a drill pointed a run at.
    ///
    /// For the drills that override `SAFIX_STAGING_DIR` themselves, whose
    /// residue is therefore not under [`Fixture::staging_dir`].
    pub fn roots_in(directory: &Path) -> Vec<PathBuf> {
        let mut found = roots_under(directory);
        found.sort();
        found
    }

    /// Whether this fixture's staging root holds a file carrying this text.
    ///
    /// How a test sees that a generator's script has run as far as writing an
    /// output, which is the window a signal during generation is aimed at.
    pub fn holds_staged(&self, needle: &str) -> bool {
        self.staging_roots()
            .iter()
            .any(|root| search(root, needle).is_some())
    }

    /// Whether a write has made its candidate document and is running no child
    /// of its own.
    ///
    /// The candidate is created empty before sops runs and filled by it, so a
    /// candidate with content and no child running is a write past its
    /// encryption of the empty document and waiting for what it reads next: the
    /// value, or its confirmation.
    pub fn waiting_with_a_candidate(&self, pid: u32) -> bool {
        descendants(pid).is_empty()
            && self
                .scratch_files()
                .iter()
                .any(|path| std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0))
    }

    /// One invocation, signalled once it has been seen to reach a window.
    ///
    /// The window is a condition on what the run has observably done — a
    /// candidate document written, a staging root holding an output, a child
    /// of its own running — rather than a time by which it is assumed to have
    /// got there. A delay is an assumption a loaded machine breaks: a signal
    /// sent too early lands before the window, where the run exits for a reason
    /// the test does not name or dies before its handler exists, and one sent
    /// too late lands after it.
    ///
    /// Standard input is a pipe this process keeps the write end of, so a read
    /// that is not answered blocks rather than seeing end of input — the
    /// difference between a run that was interrupted and one that ran out of
    /// input, which exit differently and must not be confused. The feed is
    /// written first, and the window counts as reached only once the run has
    /// read all of it, so a test that fed a value signals a run that holds it.
    ///
    /// The run leads a process group of its own. [`Addressee::Group`] signals
    /// the group, which is what a keyboard interrupt does and kills any child
    /// the run has at the same instant. [`Addressee::CommandThen`] signals the
    /// runtime alone, which leaves its child running, and is how a test asks
    /// what the runtime does while one is. Where this process has a terminal
    /// the run gets a session of its own as well, because a run that found one
    /// would read its value from `/dev/tty` and wait there whatever the
    /// fixture fed it.
    ///
    /// A run that exits before the window is not signalled, and the status it
    /// exited with is what the test then reads. A run that neither exits nor
    /// reaches the window is killed, and the test fails saying so rather than
    /// signalling it somewhere the test does not name.
    pub fn interrupt_when(
        &self,
        window: &dyn Fn(u32) -> bool,
        signal: rustix::process::Signal,
        addressee: Addressee<'_>,
        arguments: &[&str],
        feed: &str,
        extra: &[(&str, &str)],
    ) -> Run {
        use std::os::unix::process::CommandExt as _;

        let (reader, writer) = std::io::pipe().expect("could not open a pipe");
        let unread = reader.try_clone().expect("the pipe cannot be duplicated");
        let mut command = if let Some(setsid) = detached() {
            // Spawned as no group's leader, so `setsid` makes the session in
            // place and execs the runtime as the process spawned here.
            let mut command = confined(setsid);
            command.arg(safix());
            command
        } else {
            let mut command = confined(safix());
            command.process_group(0);
            command
        };
        command.args(acknowledged(arguments));
        self.environment(&mut command, Reporter::Plain);
        for (name, value) in extra {
            command.env(name, value);
        }
        command.stdin(Stdio::from(reader));
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let mut child = command.spawn().expect("could not spawn the command");
        drop(command);

        let mut held = writer;
        if !feed.is_empty() {
            held.write_all(feed.as_bytes()).unwrap();
            held.flush().unwrap();
        }
        let stdout = drain_on_a_thread(child.stdout.take());
        let stderr = drain_on_a_thread(child.stderr.take());

        let id = child.id();
        let pid = rustix::process::Pid::from_raw(i32::try_from(id).expect("a pid fits in an i32"))
            .expect("the spawned command has a pid");
        let deadline = std::time::Instant::now() + INTERRUPT_WINDOW_DEADLINE;
        loop {
            if child
                .try_wait()
                .expect("the command cannot be waited on")
                .is_some()
            {
                break;
            }
            let consumed = rustix::io::ioctl_fionread(&unread).is_ok_and(|left| left == 0);
            if consumed && window(id) {
                let _ = match addressee {
                    Addressee::Group => rustix::process::kill_process_group(pid, signal),
                    Addressee::CommandThen(then) => {
                        let sent = rustix::process::kill_process(pid, signal);
                        then();
                        sent
                    }
                };
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                let _ = child.wait();
                panic!(
                    "the run did not reach the window it was to be interrupted in within \
                     {INTERRUPT_WINDOW_DEADLINE:?}\n{}",
                    String::from_utf8_lossy(&stderr.join().unwrap_or_default())
                );
            }
            std::thread::sleep(INTERRUPT_POLL);
        }
        let status = child.wait().expect("the command did not finish");
        drop(held);
        Run {
            code: status.code(),
            stdout: stdout.join().unwrap_or_default(),
            stderr: String::from_utf8_lossy(&stderr.join().unwrap_or_default()).into_owned(),
        }
    }

    /// One invocation of a program standing in for the binary, which is how a
    /// drill puts a deliberately damaged runtime in its place.
    pub fn run_program(
        &self,
        program: &str,
        arguments: &[&str],
        stdin: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Run {
        self.invoke(program, arguments, stdin, Reporter::Plain, extra)
    }

    /// The temporary directory a run stages in, which is where a value must
    /// never be found afterwards.
    pub fn tmpdir(&self) -> PathBuf {
        self.work.join("tmp")
    }

    /// A path under the fixture's scratch directory, for a spool a shim writes.
    pub fn scratch(&self, name: &str) -> PathBuf {
        self.work.join(name)
    }

    /// `set`, with the value piped.
    ///
    /// Standard input is a pipe here and never a terminal, so this is the stream
    /// source: the bytes given are the bytes stored, and nothing prompts. It used
    /// to write the value twice, because a pipe took the prompt path and read two
    /// lines from it; a caller wanting that path now says so with
    /// [`Fixture::set_on_a_terminal`].
    pub fn set(&self, user: &str, name: &str, value: &str) -> Run {
        self.run_with(&["set", user, name], value)
    }

    /// `set` with a real terminal on standard input, and the two lines typed into
    /// it.
    ///
    /// A pseudoterminal rather than a pipe, because the fork under test is the
    /// terminal test on standard input: a pipe now takes the stream source, and
    /// there is no other way left to reach the prompt path. The pair the command
    /// reads is written as two lines, which is what a person typing does.
    ///
    /// `setsid` sits above the command where this process has a controlling
    /// terminal, for the reason [`detached`] gives and one more of its own: the
    /// prompt prefers `/dev/tty` over standard input, so a run that kept this
    /// process's terminal would read the two lines from the developer's keyboard
    /// rather than from the pseudoterminal. Detached, the command has no
    /// controlling terminal, `/dev/tty` does not open, and the reads land on the
    /// pseudoterminal that standard input is.
    pub fn set_on_a_terminal(&self, arguments: &[&str], typed: &str) -> Run {
        let terminal = Pty::open();
        let mut command = match detached() {
            Some(setsid) => {
                let mut command = confined(setsid);
                command.arg("-w").arg(safix());
                command
            }
            None => confined(safix()),
        };
        command.args(acknowledged(arguments));
        self.environment(&mut command, Reporter::Plain);
        command.stdin(Stdio::from(terminal.slave));
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let child = command.spawn().expect("could not spawn the command");

        // The typed lines, then the end-of-input character. A pipe signals the end
        // of its input by being closed; a pseudoterminal has no writer to close —
        // closing the master leaves the slave's reads failing with EIO rather than
        // reporting the end — so the end is signalled the way a person signals it,
        // with the terminal's own EOF at the start of a line. Without it a run that
        // is given fewer lines than it reads waits forever instead of being
        // refused.
        let mut master = std::fs::File::from(terminal.master);
        master.write_all(typed.as_bytes()).unwrap();
        master.write_all(&[END_OF_INPUT]).unwrap();
        master.flush().unwrap();

        let output = child
            .wait_with_output()
            .expect("the command did not finish");
        drop(master);
        Run {
            code: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// `view` or `edit` driven through a picker, on the terminal it draws on
    /// and reads from.
    ///
    /// [`Fixture::set_on_a_terminal`]'s sibling, and it differs in what the
    /// pseudoterminal is attached to: a prompt reads from a terminal and writes
    /// its own prompt to standard error, so that helper attaches the slave to
    /// standard input alone; a picker reads keystrokes from the terminal too,
    /// so this one attaches the slave to standard input and keeps both other
    /// streams pipes, which is what leaves a refusal and anything written to
    /// standard output separable from the drawing.
    ///
    /// The drawing needs no stream of its own: the run is a session leader that
    /// has claimed the pseudoterminal, so the picker's own `/dev/tty` is that
    /// terminal and every frame reaches the master whatever the standard
    /// streams are.
    ///
    /// This is the `behavioural-suite` requirement this change adds: the picker
    /// is driven by keystrokes on a real terminal rather than through a
    /// selection seam in the binary, because a seam is a second code path
    /// shipping to operators whose only caller is a test.
    pub fn pick_on_a_terminal(&self, arguments: &[&str], keystrokes: &str) -> Run {
        self.pick(&Pick {
            arguments,
            keystrokes: &[&[keystrokes]],
            ..Pick::default()
        })
        .run
    }

    /// One picker run, in whichever of its shapes a test needs.
    pub fn pick(&self, pick: &Pick) -> Picked {
        use rustix::pty::ptsname;

        let master = terminal_master();
        let name = ptsname(&master, Vec::new()).expect("the pair has no name");
        let path = PathBuf::from(String::from_utf8_lossy(name.as_bytes()).into_owned());
        // `NOCTTY`, and the run depends on it: opening a terminal without it makes
        // it this process's own controlling terminal wherever this process is a
        // session leader, and the run's own session leader would then be unable
        // to claim it — leaving the suite's own process in the terminal's
        // foreground group, where the hangup the run's exit sends lands on the
        // test rather than on the run.
        let slave = open_without_claiming(&path);
        let before = rustix::termios::tcgetattr(&slave).expect("the pair has no attributes");
        // A size, so the frame a test reads is the frame this file describes
        // rather than the fallback the runtime uses for a terminal that will
        // not say: `openpt` leaves the pair at zero by zero. Wide enough that
        // the eight-column table is not cut, and tall enough for the value
        // pane and every entry a fixture seeds.
        rustix::termios::tcsetwinsize(
            &slave,
            rustix::termios::Winsize {
                ws_row: PICKER_ROWS,
                ws_col: PICKER_COLUMNS,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .expect("the pair will not take a size");

        let mut command = self.picker_command(pick, &slave);
        let mut child = command.spawn().expect("could not spawn the command");

        // Every description of the slave this process holds goes now, so the
        // master's reads end when the run does rather than blocking on a
        // terminal nobody is writing to — `command` keeps its own copies of
        // whatever was handed to the child, so it goes too. The attributes are
        // read back afterwards for as long as `held` keeps the master open;
        // where from is platform-specific, see below.
        drop(command);
        drop(slave);
        let mut terminal =
            std::fs::File::from(master.try_clone().expect("the master cannot be duplicated"));
        let held = master.try_clone().expect("the master cannot be duplicated");
        let (drawn, reader) = Drawn::read_from(master);

        if let Some(held) = &pick.held {
            type_while_held(&mut terminal, held, &path, &drawn);
        }
        type_at(&mut terminal, pick.keystrokes, pick.drawn_before, &drawn);

        let mut piped = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_end(&mut piped);
        }
        let mut refusals = Vec::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_end(&mut refusals);
        }
        let status = child.wait().expect("the command did not finish");
        drop(terminal);
        let _ = reader.join();
        let drawn = drawn.take();

        // linux keeps a pair's attributes across the slave's last close, and
        // the master has attributes of its own, so they are read through a
        // fresh opening of the slave. darwin is the other way round on both
        // counts: opening a slave nobody has open resets its attributes to the
        // defaults (`ptsopen` in xnu's `bsd/kern/tty_dev.c`), and the session
        // leader's exit revokes the terminal, so a fresh opening would read
        // the defaults whatever the run left and `restored` would hold
        // vacuously; an ioctl on the master reaches the one `struct tty` the
        // pair shares, which `ttyclose` leaves as the run left it.
        #[cfg(target_os = "macos")]
        let after = rustix::termios::tcgetattr(&held).ok();
        #[cfg(not(target_os = "macos"))]
        let after = rustix::termios::tcgetattr(open_without_claiming(&path)).ok();
        drop(held);
        let restored = after.is_some_and(|after| {
            after.local_modes == before.local_modes && after.input_modes == before.input_modes
        });

        Picked {
            run: Run {
                code: status.code(),
                stdout: piped,
                stderr: String::from_utf8_lossy(&refusals).into_owned(),
            },
            drawn: String::from_utf8_lossy(&drawn).into_owned(),
            restored,
        }
    }

    /// A `nix` that holds the first evaluation a run asks for until the test
    /// lets it go, and answers every evaluation as the fixture's own does.
    ///
    /// The first evaluation is the start of a run's slow work, so a run held
    /// there is one whose keys typed now are typed before anything was asked.
    pub fn held_nix(&self) -> HeldNix {
        use std::os::unix::fs::PermissionsExt as _;

        let reached = self.work.join("nix-held");
        let release = self.work.join("nix-released");
        let program = self.work.join("held-nix");
        // Bounded, so a held run that was killed where it waited leaves no
        // loop behind it for much longer than a picker run is allowed.
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nif (set -C; : > '{}') 2>/dev/null; then\n  n=0\n  \
                 while [ ! -e '{}' ] && [ \"$n\" -lt 2000 ]; do sleep 0.01; n=$((n + 1)); done\n\
                 fi\nexec '{}' \"$@\"\n",
                reached.display(),
                release.display(),
                nix_stub()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        HeldNix {
            program: program.to_str().unwrap().to_owned(),
            reached,
            release,
        }
    }

    /// The state directory a picker run remembers itself in.
    ///
    /// Inside the fixture, so what one run left showing is what the next run of
    /// the same fixture opens with and nothing outside it is read or written.
    pub fn picker_state(&self) -> PathBuf {
        self.work.join("state")
    }

    /// The command one picker run is spawned as.
    ///
    /// Led by [`claiming_the_terminal`], which is the whole point: a picker
    /// opens `/dev/tty`, and only a session leader that has claimed this
    /// pseudoterminal has one. The leader executes in place rather than
    /// forking, so the status the test reads is the run's own.
    fn picker_command(&self, pick: &Pick, slave: &std::fs::File) -> Command {
        let mut command = claiming_the_terminal();
        match pick.interrupt {
            // `timeout` signals the process it spawned, which is the runtime,
            // and `--preserve-status` is what lets the runtime's own 130 be
            // observed rather than timeout's 124.
            Some((seconds, signal)) => {
                command
                    .arg(binary_on_path("timeout"))
                    .arg("--preserve-status")
                    .arg("-s")
                    .arg(signal)
                    .arg(seconds);
            }
            // A picker that never exits would hang the suite rather than fail
            // it, and a hang says nothing about what went wrong. The deadline
            // is far longer than any keystroke sequence a test sends.
            None => {
                command
                    .arg(binary_on_path("timeout"))
                    .arg("--preserve-status")
                    .arg("-s")
                    .arg("TERM")
                    .arg(pick.deadline.unwrap_or(PICKER_DEADLINE));
            }
        }
        command.arg(safix());
        command.args(acknowledged(pick.arguments));
        self.environment(
            &mut command,
            if pick.graphical {
                Reporter::Graphical
            } else {
                Reporter::Plain
            },
        );
        // The picker remembers what the last run left showing, in the state
        // directory. Pinned inside the fixture so a run reads what an earlier
        // run of the same fixture wrote and never what the developer's own
        // picker wrote: the state directory is otherwise `$HOME/.local/state`,
        // and `HOME` is the fixture, but a developer with `XDG_STATE_HOME` set
        // would have their own file read here.
        command.env("XDG_STATE_HOME", self.picker_state());
        for (variable, value) in pick.extra {
            command.env(variable, value);
        }
        // Standard input is the only stream the terminal is: the run claims the
        // pseudoterminal as its controlling terminal, so the picker's `/dev/tty`
        // is that terminal whatever the other two are, and a pipe on each of
        // them keeps what a run writes to a stream separable from what it drew.
        command.stdin(Stdio::from(
            slave.try_clone().expect("the slave cannot be duplicated"),
        ));
        command.stdout(Stdio::piped());
        if pick.prompts_on_terminal {
            // A prompt is written to standard error, and a test that waits for
            // it before typing has to see it where it types.
            command.stderr(Stdio::from(
                slave.try_clone().expect("the slave cannot be duplicated"),
            ));
        } else {
            command.stderr(Stdio::piped());
        }
        command
    }

    /// The command's own environment, ready for a caller that needs to spawn it
    /// itself.
    pub fn command(&self, arguments: &[&str]) -> Command {
        let mut command = confined(safix());
        command.args(acknowledged(arguments));
        self.environment(&mut command, Reporter::Plain);
        command
    }

    fn invoke(
        &self,
        program: &str,
        arguments: &[&str],
        stdin: Option<&str>,
        reporter: Reporter,
        extra: &[(&str, &str)],
    ) -> Run {
        refuse_a_real_card(arguments, extra);
        refuse_a_real_database(self, arguments, extra);
        refuse_a_real_store(self, arguments, extra);
        refuse_a_real_vault(self, arguments, extra);
        refuse_a_real_onepassword(self, arguments, extra);
        refuse_a_real_keyring(self, arguments, extra);
        refuse_a_real_manager(self, arguments, extra);
        refuse_a_real_tool(self, arguments, extra);
        refuse_a_real_secret_server(self, arguments, extra);
        let mut command = match (stdin, detached()) {
            (Some(_), Some(setsid)) => {
                let mut command = confined(setsid);
                command.arg("-w").arg(program);
                command
            }
            _ => confined(program),
        };
        // `run_program` sends this at `strace` and at the shim as well as at
        // safix, and neither of those knows the acknowledgement.
        if program == safix() {
            command.args(acknowledged(arguments));
        } else {
            command.args(arguments);
        }
        self.environment(&mut command, reporter);
        for (name, value) in extra {
            command.env(name, value);
        }
        command.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let child = command.spawn().expect("could not spawn the command");
        finish(child, stdin)
    }

    fn environment(&self, command: &mut Command, reporter: Reporter) {
        let contract = self.work.join("contract.json");
        if contract.exists() {
            command.env("SAFIX_FIXTURE_CONTRACT", contract);
        }
        command
            .current_dir(&self.repo)
            .env("HOME", &self.work)
            .env("TMPDIR", self.work.join("tmp"))
            .env("USER", "alice")
            .env("SOPS_AGE_KEY_FILE", &self.key_file)
            .env("SAFIX_REPO_ROOT", &self.repo)
            .env("SAFIX_STAGING_DIR", self.staging_dir())
            .env("SAFIX_NIX", nix_stub())
            .env(
                "SAFIX_FIXTURE_PLACEMENTS",
                self.work.join("placements.json"),
            )
            .env("SAFIX_FIXTURE_AUDIENCES", self.work.join("audiences.json"))
            .env("SAFIX_FIXTURE_GOVERNED", self.work.join("governed.json"))
            .env(
                "SAFIX_FIXTURE_RECIPIENTS",
                self.work.join("recipients.json"),
            )
            .env(
                "SAFIX_FIXTURE_DELEGATION",
                self.work.join("delegation.json"),
            )
            .env("SAFIX_FIXTURE_ROTATION", self.work.join("rotation.json"))
            .env("SAFIX_FIXTURE_GENPLAN", self.work.join("genplan.json"))
            .env("SAFIX_FIXTURE_BRIDGE", self.work.join("bridge.json"))
            .env("SAFIX_FIXTURE_KEEPASSXC", self.work.join("keepassxc.json"))
            .env("SAFIX_FIXTURE_PASS", self.work.join("pass.json"))
            .env("SAFIX_FIXTURE_BITWARDEN", self.work.join("bitwarden.json"))
            .env(
                "SAFIX_FIXTURE_ONEPASSWORD",
                self.work.join("onepassword.json"),
            )
            .env("SAFIX_FIXTURE_STORES", self.work.join("stores.json"))
            .env("SAFIX_FIXTURE_HOOK", self.work.join("hook.json"))
            .env(
                "SAFIX_FIXTURE_ENROLL_HOOK",
                self.work.join("enroll-hook.json"),
            )
            .env(
                "SAFIX_FIXTURE_AGE_PLUGINS",
                self.work.join("age-plugins.json"),
            )
            .env(
                "SAFIX_FIXTURE_SUBJECTS",
                self.work.join("subjects-lib.json"),
            )
            .env("SAFIX_FIXTURE_RULES", self.work.join("rules.txt"))
            .env(
                "SAFIX_FIXTURE_VAULT_DECLARED",
                self.work.join("vault-declared.json"),
            )
            .env(
                "SAFIX_FIXTURE_VAULT_RULES",
                self.work.join("vault-rules.json"),
            )
            .env(
                "SAFIX_FIXTURE_FLAKE_METADATA",
                self.work.join("flake-metadata.json"),
            )
            // The two the developer's own shell almost certainly sets. A test
            // that inherited them would open whoever is running it into their
            // real editor, on a fixture value, and wait; and one that passed
            // would have proved something about that machine. Every editor test
            // names the one it wants through `run_env`, which is applied after
            // this.
            .env_remove("VISUAL")
            .env_remove("EDITOR")
            // The identity a commit carries is resolved by git, which reads these
            // before it reads the repository's configuration. A run that inherited
            // them would be judged against whoever is running the suite, so a
            // delegation test would pass or fail by a property of that machine;
            // removed, `git config user.name` in the fixture repository is the
            // whole of what decides it.
            .env_remove("GIT_AUTHOR_NAME")
            .env_remove("GIT_AUTHOR_EMAIL")
            .env_remove("GIT_COMMITTER_NAME")
            .env_remove("GIT_COMMITTER_EMAIL")
            .env_remove("EMAIL")
            // The access log's own configuration is the fixture's: no config
            // the developer keeps, no reason they exported, and no coding agent
            // the suite happens to run under deciding whether a run is refused.
            // The access-log tests set what they exercise through `run_env`.
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove(safix_core::access::REASON_VARIABLE);
        for variable in safix_core::access::VARIABLES {
            command.env_remove(variable);
        }
        match reporter {
            Reporter::Plain => command.env("SAFIX_ERROR_FORMAT", "plain"),
            Reporter::Graphical => command.env_remove("SAFIX_ERROR_FORMAT"),
        };
    }

    // ── what a run did to the repository ───────────────────────────────────

    /// One git question, answered in the fixture repository.
    pub fn git(&self, arguments: &[&str]) -> String {
        self.git_at(&self.repo, arguments)
    }

    /// One git question, answered in the vault repository, once
    /// [`Fixture::declare_vault`] has stood one up.
    pub fn vault_git(&self, arguments: &[&str]) -> String {
        self.git_at(&self.vault_root(), arguments)
    }

    /// One git question, answered in the named repository.
    fn git_at(&self, root: &Path, arguments: &[&str]) -> String {
        let mut command = confined("git");
        command.arg("-C").arg(root).args(arguments);
        command.env("HOME", &self.work);
        let output = command.output().expect("could not run git");
        assert!(
            output.status.success(),
            "git {} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .trim_end_matches('\n')
            .to_owned()
    }

    /// The commit the repository is on.
    pub fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }

    /// The subject of one commit.
    pub fn subject(&self, revision: &str) -> String {
        self.git(&["log", "-1", "--format=%s", revision])
    }

    /// The whole message of one commit, subject and body.
    pub fn message(&self, revision: &str) -> String {
        self.git(&["log", "-1", "--format=%s%n%b", revision])
    }

    /// The paths in one commit, sorted. This is the projection the retired
    /// comparative harness canonicalized, expressed as something to assert
    /// against.
    pub fn paths_in(&self, revision: &str) -> Vec<String> {
        let mut paths: Vec<String> = self
            .git(&["show", "--name-only", "--format=", revision])
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        paths.sort();
        paths
    }

    /// The commit naming this phrase in its subject, if there is one.
    pub fn commit_matching(&self, phrase: &str) -> String {
        self.git(&["log", "--format=%H", &format!("--grep={phrase}"), "-1"])
    }

    /// Whether the working tree and index are clean.
    pub fn status(&self) -> String {
        self.git(&["status", "--porcelain"])
    }

    /// The paths staged but not committed.
    pub fn staged(&self) -> Vec<String> {
        self.git(&["diff", "--cached", "--name-only"])
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Every key's ciphertext line in a sops file, by key.
    ///
    /// Comparing two of these across a write is how a bystander key is shown to
    /// be byte-identical without its value ever being rendered.
    pub fn ciphertext_lines(&self, relative: &str) -> BTreeMap<String, String> {
        let text = std::fs::read_to_string(self.repo.join(relative)).unwrap();
        text.lines()
            .filter_map(|line| {
                let (key, rest) = line.split_once(": ")?;
                (!key.starts_with(' ') && rest.starts_with("ENC["))
                    .then(|| (key.to_owned(), line.to_owned()))
            })
            .collect()
    }

    /// One key's value, decrypted with the identity minted for this fixture.
    pub fn value(&self, relative: &str, key: &str) -> String {
        let mut command = confined("sops");
        command
            .arg("decrypt")
            .arg("--extract")
            .arg(format!("[\"{key}\"]"))
            .arg(relative)
            .current_dir(&self.repo)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        capture(&mut command)
    }

    /// One key's value to the byte, where [`Fixture::value`] trims a closing
    /// line break off what `sops` printed.
    pub fn exact_value(&self, relative: &str, key: &str) -> String {
        let mut command = confined("sops");
        command
            .args(["decrypt", "--output-type", "json", relative])
            .current_dir(&self.repo)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        let document: Value = serde_json::from_str(&capture(&mut command)).unwrap();
        document[key].as_str().unwrap().to_owned()
    }

    /// One key's value, decrypted from the vault repository with the
    /// identity minted for this fixture. Both names are the readable ones, as
    /// [`vault_file`] and [`vault_key`] take them.
    pub fn vault_value(&self, relative: &str, key: &str) -> String {
        let (relative, key) = (vault_file(relative), vault_key(relative, key));
        let mut command = confined("sops");
        command
            .arg("decrypt")
            .arg("--extract")
            .arg(format!("[\"{key}\"]"))
            .arg(relative)
            .current_dir(self.vault_root())
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        capture(&mut command)
    }

    /// Whether a file exists in the vault repository, named as
    /// [`vault_file`] takes it.
    pub fn vault_exists(&self, relative: &str) -> bool {
        self.vault_root().join(vault_file(relative)).exists()
    }

    /// The bytes of a vault repository file, named as [`vault_file`] takes it.
    pub fn vault_read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.vault_root().join(vault_file(relative))).unwrap()
    }

    /// Whether a file exists in the repository.
    pub fn exists(&self, relative: &str) -> bool {
        self.repo.join(relative).exists()
    }

    /// The bytes of a repository file.
    pub fn read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.repo.join(relative)).unwrap()
    }

    /// The `(created, updated)` a stamp record holds, or `None` when the
    /// record is absent.
    ///
    /// Parsed here rather than read through `safix_core::stamps` on purpose: a
    /// test asserting the recorded dates against the runtime's own reader
    /// would pass for a record the runtime writes and reads consistently
    /// wrongly. The two numbers are read out of the committed line instead,
    /// which is the file an operator and a `git show` see.
    pub fn stamps_of(&self, relative: &str) -> Option<(u64, u64)> {
        let text = std::fs::read_to_string(self.repo.join(relative)).ok()?;
        let line = text.strip_suffix('\n').unwrap_or(&text).to_owned();
        let mut fields = line.split(' ');
        assert_eq!(fields.next(), Some("v1"), "the record's format tag: {line}");
        let created = fields.next().unwrap().strip_prefix("created=").unwrap();
        let updated = fields.next().unwrap().strip_prefix("updated=").unwrap();
        assert_eq!(fields.next(), None, "the record holds one line: {line}");
        Some((created.parse().unwrap(), updated.parse().unwrap()))
    }

    /// Write a file into the repository.
    pub fn write(&self, relative: &str, contents: &str) {
        let path = self.repo.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
    }

    /// Whether any path under the repository, or under the run's `TMPDIR`,
    /// holds this text.
    ///
    /// The value a refused run read must survive in neither.
    pub fn holds_anywhere(&self, needle: &str) -> Option<PathBuf> {
        [self.repo.clone(), self.work.join("tmp")]
            .into_iter()
            .find_map(|root| search(&root, needle))
    }

    /// Whether a scratch file was left beside a secret.
    pub fn scratch_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        collect(&self.repo, &mut found, &|name| name.contains("safix-tmp"));
        found
    }

    // ── building the subject ───────────────────────────────────────────────

    /// A real multi-key sops file at this path, carrying exactly these keys,
    /// written through the fixture policy and committed.
    pub fn make_sops_file(&self, relative: &str, keys: &[&str]) {
        let plain = self.work.join("plain.yaml");
        let mut text = String::new();
        for key in keys {
            writeln!(text, "{key}: \"fixture-value-for-{key}\"").unwrap();
        }
        std::fs::write(&plain, text).unwrap();
        if let Some(parent) = self.repo.join(relative).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut command = confined("sops");
        command
            .arg("encrypt")
            .arg("--filename-override")
            .arg(relative)
            .arg("--input-type")
            .arg("yaml")
            .arg("--output-type")
            .arg("yaml")
            .arg(&plain)
            .current_dir(&self.repo)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        let encrypted = capture_bytes(&mut command);
        std::fs::write(self.repo.join(relative), encrypted).unwrap();
        self.git(&["add", "--", relative]);
        self.git(&["commit", "-q", "-m", &format!("fixture: {relative}")]);
    }

    /// A file encrypted straight to the named recipients, going around the
    /// creation rules.
    ///
    /// `--config /dev/null` because the recipients must come from `--age` and
    /// from nothing else: sops otherwise searches upward for a `.sops.yaml` and
    /// the fixture would depend on which directory the test was invoked from.
    pub fn encrypt_to(&self, relative: &str, recipients: &[&str], contents: &str) {
        let plain = self.work.join("straight.yaml");
        std::fs::write(&plain, contents).unwrap();
        if let Some(parent) = self.repo.join(relative).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut command = confined("sops");
        command
            .arg("--config")
            .arg("/dev/null")
            .arg("encrypt")
            .arg("--age")
            .arg(recipients.join(","))
            .arg("--input-type")
            .arg("yaml")
            .arg("--output-type")
            .arg("yaml")
            .arg(&plain)
            .current_dir(&self.repo)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        let encrypted = capture_bytes(&mut command);
        std::fs::write(self.repo.join(relative), encrypted).unwrap();
    }

    /// A file encrypted straight to the named recipients inside the vault
    /// repository, going around the creation rules — the vault-rooted
    /// counterpart of [`Fixture::encrypt_to`], for a document a test wants to
    /// exist at [`Fixture::vault_root`] without going through `safix` itself.
    ///
    /// `relative` and the keys of `contents`, one `key: value` a line, are the
    /// readable names; what is written has the vault's.
    pub fn encrypt_to_vault(&self, relative: &str, recipients: &[&str], contents: &str) {
        let vault = self.vault_root();
        let plain = self.work.join("vault-straight.yaml");
        let mut keyed = String::new();
        for line in contents.lines() {
            let (key, value) = line.split_once(": ").unwrap();
            writeln!(keyed, "{}: {value}", vault_key(relative, key)).unwrap();
        }
        std::fs::write(&plain, keyed).unwrap();
        let relative = &vault_file(relative);
        if let Some(parent) = vault.join(relative).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut command = confined("sops");
        command
            .arg("--config")
            .arg("/dev/null")
            .arg("encrypt")
            .arg("--age")
            .arg(recipients.join(","))
            .arg("--input-type")
            .arg("yaml")
            .arg("--output-type")
            .arg("yaml")
            .arg(&plain)
            .current_dir(&vault)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        let encrypted = capture_bytes(&mut command);
        std::fs::write(vault.join(relative), encrypted).unwrap();
    }

    /// Replace the creation rules this fixture's vault implies with one rule,
    /// granting `recipients` for the document the readable path `relative`
    /// names.
    ///
    /// For a test about rules that disagree with the audiences; a vault whose
    /// rules are the ones its audiences imply needs no call to this.
    pub fn set_vault_rules(&mut self, relative: &str, recipients: &[&str]) {
        self.set_vault_rules_many(&[(relative, recipients)]);
    }

    /// [`Fixture::set_vault_rules`], generalized to cover several documents
    /// at once — one rule per `(relative, recipients)` pair, in the same
    /// shape — for a fixture relocating more than one document in the same
    /// run.
    pub fn set_vault_rules_many(&mut self, rules: &[(&str, &[&str])]) {
        let rules: Vec<(String, Vec<&str>)> = rules
            .iter()
            .map(|(relative, recipients)| (vault_file(relative), recipients.to_vec()))
            .collect();
        self.vault_rules = Some(vault_rules_text(&rules));
        self.write_fixtures();
    }

    /// Declare the declaring flake's lock nodes for the lock-bump disclosure:
    /// each a name and the local path its `locked` source names, replacing
    /// whatever this fixture named before — the single-match case needs exactly
    /// one node whose path matches [`Fixture::vault_root`], and the zero-match
    /// and many-match cases need zero or more than one, so a method that
    /// accumulated across calls would make one drill's fixture the next's
    /// residue.
    pub fn set_flake_lock_nodes(&mut self, nodes: &[(&str, &Path)]) {
        self.flake_lock_nodes = nodes
            .iter()
            .map(|(name, path)| ((*name).to_owned(), path.to_path_buf()))
            .collect();
        self.write_fixtures();
    }

    /// Re-wrap a file to the creation rule that covers it, which is what
    /// `safix fix` runs.
    pub fn updatekeys(&self, relative: &str) {
        let mut command = confined("sops");
        command
            .arg("updatekeys")
            .arg("-y")
            .arg(relative)
            .current_dir(&self.repo)
            .env("SOPS_AGE_KEY_FILE", &self.key_file);
        run_to_success(&mut command, "re-wrapping the drifted file");
    }

    /// The two people the fixture policy anchors, declared as `adduser` writes
    /// them and tracked, because the policy the stub renders follows what git
    /// tracks.
    pub fn seed_declarations(&self) {
        for (user, recipient) in [("alice", self.alice.clone()), ("bob", self.bob.clone())] {
            self.write_declaration(user, &recipient);
        }
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "fixture: two declared people"]);
    }

    pub fn relocate(path: &std::path::Path, moved: bool) {
        let dest = if moved {
            let dir = path.parent().unwrap().join("elsewhere");
            std::fs::create_dir(&dir).unwrap();
            dir.join(path.file_name().unwrap())
        } else {
            path.with_file_name("renamed")
                .with_extension(path.extension().unwrap())
        };
        std::fs::rename(path, dest).unwrap();
    }

    /// A scratch directory of this fixture's own, made rather than named.
    pub fn scratch_dir(&self, name: &str) -> PathBuf {
        let path = self.work.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    /// A recipient minted here, for a person the fixture does not declare.
    pub fn new_recipient(&self) -> String {
        self.recipient_minted_with(identity_kind())
    }

    /// A classic X25519 recipient minted here, whatever kind the run's fixture
    /// identities are: for a claim about a classic stanza, which a hybrid
    /// fixture recipient cannot stand in for.
    pub fn new_classic_recipient(&self) -> String {
        self.recipient_minted_with(CLASSIC)
    }

    fn recipient_minted_with(&self, kind: &str) -> String {
        let path = self.work.join("stranger-key.txt");
        run_to_success(
            keygen(kind).arg("-o").arg(&path),
            "minting a stranger's identity",
        );
        let recipient = capture(confined("age-keygen").arg("-y").arg(&path));
        std::fs::remove_file(&path).unwrap();
        recipient
    }

    /// A recipient minted here together with its identity file, which the test
    /// keeps and the command is never given.
    ///
    /// What a test playing a person who has left needs: the identity they still
    /// hold after their access was removed, kept outside every location the
    /// command's environment points sops at.
    pub fn new_identity(&self, name: &str) -> (String, PathBuf) {
        let path = self
            .scratch_dir("kept-identities")
            .join(format!("{name}-key.txt"));
        run_to_success(
            keygen(identity_kind()).arg("-o").arg(&path),
            "minting a kept identity",
        );
        let recipient = capture(confined("age-keygen").arg("-y").arg(&path));
        (recipient, path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Every plaintext this test wrote is under here, so it goes on every
        // exit path including a panicking one. On tmpfs the pages are freed with
        // the directory.
        let _ = std::fs::remove_dir_all(&self.work);
        if let Some(disk_staging) = &self.disk_staging {
            let _ = std::fs::remove_dir_all(disk_staging);
        }
    }
}

/// A freshly allocated pseudoterminal pair.
///
/// The master is what a test types into and the slave is what the command's
/// standard input is. Opened here rather than by standing a program such as
/// `script` in front of the command, so the suite's dependency set does not grow
/// and the environment reaches the command the way every other run's does.
struct Pty {
    master: std::os::fd::OwnedFd,
    slave: std::os::fd::OwnedFd,
}

impl Pty {
    fn open() -> Self {
        use rustix::pty::ptsname;

        let master = terminal_master();
        let name = ptsname(&master, Vec::new()).expect("the pseudoterminal has no name");
        let path = PathBuf::from(String::from_utf8_lossy(name.as_bytes()).into_owned());

        let slave = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|cause| panic!("{} could not be opened: {cause}", path.display()));

        Self {
            master,
            slave: slave.into(),
        }
    }
}

/// Which reporter a run is made under.
#[derive(Clone, Copy)]
enum Reporter {
    /// The shell runtime's shape: one paragraph, no code.
    Plain,
    /// The graphical renderer, which names the refusal's code.
    Graphical,
}

/// The filesystem type mounted at the deepest mount point covering this path,
/// read from `/proc/mounts`.
///
/// An oracle independent of the runtime, and that independence is the whole
/// reason it exists. `staging::memory_backed` is the code under test wherever a
/// drill needs a disk-backed directory, and a drill that *selected* its fixture
/// with the function under test cannot fail when that function is defeated: a
/// probe that answered "memory-backed" for everything would make the selection
/// find nothing, and a drill that finds nothing to drill reports that it was
/// skipped and passes. So the selection is made here, from the kernel's own
/// mount table, and the runtime's probe is then held against it.
///
/// The deepest covering mount point rather than an exact match, because the
/// paths a drill hands this are directories inside a mount rather than mount
/// points themselves.
#[must_use]
pub fn mounted_filesystem(path: &Path) -> Option<String> {
    let target = std::fs::canonicalize(path).ok()?;
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (_, point, kind) = (fields.next()?, fields.next()?, fields.next()?);
        // `/proc/mounts` octal-escapes a space in a mount point; a path holding
        // one is not a path this suite makes, and treating the escape as
        // literal would only ever fail to match.
        let point = PathBuf::from(point);
        if target.starts_with(&point) {
            let depth = point.components().count();
            if best.as_ref().is_none_or(|(seen, _)| depth > *seen) {
                best = Some((depth, kind.to_owned()));
            }
        }
    }
    best.map(|(_, kind)| kind)
}

/// Filesystems the kernel keeps entirely in memory.
///
/// `tmpfs` and `ramfs` are what `staging.rs` admits by magic number. `devtmpfs`
/// is here as well and is not a widening: it is a tmpfs instance the kernel
/// mounts for `/dev`, and it reports the tmpfs magic to `statfs`, so a table
/// reading that called it disk-backed would disagree with the probe about a
/// mount both are right about.
const MEMORY_FILESYSTEMS: &[&str] = &["tmpfs", "ramfs", "devtmpfs"];

/// Whether the kernel says this path's filesystem keeps its pages in memory.
///
/// Answered from the mount table rather than from `statfs`, so this reading and
/// the runtime's share no code.
#[must_use]
pub fn kernel_says_memory_backed(path: &Path) -> Option<bool> {
    let kind = mounted_filesystem(path)?;
    Some(MEMORY_FILESYSTEMS.contains(&kind.as_str()))
}

/// A directory the kernel's mount table reports as disk-backed, if one is
/// reachable.
///
/// `None` where every candidate is memory-backed, which is a real state — a
/// build sandbox whose whole tree is a tmpfs is one — and is reported rather
/// than treated as a pass.
///
/// `preferred` goes in front of the conventional candidates rather than behind
/// them, so a caller holding a directory of its own — [`Fixture::disk_staging_dir`]
/// is the one that does — gets that one back and not a directory the rest of the
/// machine also writes into. It is still checked against the mount table like
/// any other candidate, so the answer remains the kernel's rather than the
/// caller's assumption about where its own scratch landed.
#[must_use]
pub fn disk_backed_directory(preferred: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = preferred.map(Path::to_path_buf).into_iter().collect();
    // The checkout is last. It is the one candidate that is somebody's working
    // tree, and a scratch directory appearing in it mid-run is visible to every
    // `git` this suite and its operator run.
    candidates.extend([
        std::env::temp_dir(),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")),
    ]);
    candidates
        .into_iter()
        .find(|path| kernel_says_memory_backed(path) == Some(false))
}

/// A mode-700 disk-backed directory unique to one fixture, where this machine
/// has a disk-backed filesystem at all.
///
/// The base is chosen by the same independent oracle every other disk-backed
/// selection uses, so a machine that is tmpfs throughout answers `None` here and
/// `None` from [`disk_backed_directory`], and the drills report themselves
/// undrilled once rather than disagreeing.
fn disk_backed_scratch() -> Option<PathBuf> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = disk_backed_directory(None)?;
    let path = base.join(format!(
        "safix-disk-stage-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    // Unwrapped rather than swallowed: falling back to a shared directory here
    // would restore the residue-under-concurrency defect this exists to remove,
    // and would do it silently.
    std::fs::create_dir_all(&path).unwrap();
    permit_owner_only(&path);
    Some(path)
}

/// The stubbed clan's store holds an encoding rather than the value.
///
/// See `tests/support/clan-stub.rs`: a real clan writes ciphertext, so the
/// plaintext bytes never reach a regular file, and the stub reproduces that one
/// property so the syscall reading stays a statement about safix.
fn to_hex(value: &str) -> String {
    use std::fmt::Write as _;
    value.bytes().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn from_hex(text: &str) -> Option<String> {
    let digits: Vec<char> = text.trim().chars().collect();
    let bytes: Option<Vec<u8>> = digits
        .chunks(2)
        .map(|pair| {
            let text: String = pair.iter().collect();
            u8::from_str_radix(&text, 16).ok()
        })
        .collect();
    String::from_utf8(bytes?).ok()
}

/// Every staging root sitting directly under one directory, by the prefix
/// `staging.rs` gives them.
fn roots_under(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("safix-stage-"))
        })
        .collect()
}

/// One placement, in the shape `flake.safix.lib.placements` has.
///
/// `definitionRecord` is populated the way the resolver populates it for every
/// placement — the readable path under the default
/// `flake.safix.storage.generatorRecords` root, keyed by the entry's owner —
/// because the runtime reads the record off the placement and derives nothing.
/// A stub leaving it out would make every record-reading test fail to
/// deserialize rather than silently pass, which is the point of it being
/// non-nullable. `stampRecord` rides along the same way and for the same
/// reason, carrying the record path plus the `.stamps` suffix the resolver
/// appends.
/// Declare one rotation policy, and put one entry's placement under it.
///
/// Two acts in one call because they are never useful apart: a policy nothing
/// names sets no deadline, and an entry naming a policy the declarations do
/// not define is a fleet the resolver refuses.
impl Fixture {
    pub fn declare_rotation(&mut self, policy: &str, every_seconds: u64) {
        self.rotation[policy] = json!({ "everySeconds": every_seconds });
        self.write_fixtures();
    }

    /// Put one entry under a declared policy, as the resolver emits it.
    pub fn govern(&mut self, user: &str, name: &str, policy: &str, every_seconds: u64) {
        self.placements[user][name]["rotation"] =
            json!({ "policy": policy, "everySeconds": every_seconds });
        self.write_fixtures();
    }

    /// Write one entry's stamp record with both stamps at `seconds`.
    ///
    /// The record the verbs read is plaintext beside the value, so a test that
    /// needs a value to be old writes the date rather than waiting for one.
    pub fn stamp(&self, user: &str, name: &str, seconds: u64) {
        let relative = self.placements[user][name]["stampRecord"]
            .as_str()
            .expect("the fixture placement carries a stamp record")
            .to_owned();
        let path = self.repo.join(&relative);
        std::fs::create_dir_all(path.parent().expect("the record has a parent")).unwrap();
        std::fs::write(&path, format!("v1 created={seconds} updated={seconds}\n")).unwrap();
    }
}

fn placement(file: &str, name: &str, key: &str, origin: &str, owner: &str) -> Value {
    json!({
        "file": file, "key": key, "origin": origin,
        "owner": owner, "shared": false, "generator": null, "public": null,
        "definitionRecord": format!("state/safix/definitions/{owner}/{name}"),
        "logicalFile": null, "logicalKey": null,
        "logicalPublic": null, "logicalRecord": null,
        "stampRecord": format!("state/safix/definitions/{owner}/{name}.stamps"),
        "logicalStamp": null,
        "rotation": null,
    })
}

/// The naming key of every vault a fixture declares, which is the one
/// `modules/flake/checks/vault.nix` declares.
const NAMING_KEY: &str = "fc84b416cd03fedc2c02116b068d75c543d327361f19e3d18d9e8aa3de0f4ad2";

/// The readable tree a vault's documents are named from.
const ENCRYPTED_ROOT: &str = "secrets/safix/";

/// `resolve.nix`'s `opaqueOf`, under [`NAMING_KEY`].
fn opaque(tag: &str, logical: &str) -> String {
    safix_core::digest::sha256_hex(format!("{NAMING_KEY}|{tag}|{logical}").as_bytes())
}

/// The name a vault gives the document a readable path names, as
/// `resolve.nix`'s `vaultFile` computes it; any other path is returned as it is.
pub fn vault_file(file: &str) -> String {
    match (
        file.strip_prefix(ENCRYPTED_ROOT),
        Path::new(file)
            .extension()
            .and_then(std::ffi::OsStr::to_str),
    ) {
        (Some(logical), Some(format)) => {
            format!("secrets/{}.{format}", opaque("secrets", logical))
        }
        _ => file.to_owned(),
    }
}

/// The key a vault gives `key` inside the document a readable path names, as
/// `resolve.nix`'s `opaqueKeyOf` computes it; under any other path, and for a
/// whole-document entry, `key` itself.
pub fn vault_key(file: &str, key: &str) -> String {
    match file.strip_prefix(ENCRYPTED_ROOT) {
        Some(logical) if !key.is_empty() => opaque("key", &format!("{logical}#{key}")),
        _ => key.to_owned(),
    }
}

/// A placement as the modules emit it once a vault is declared: every
/// vault-rooted name opaque, and each readable one beside it.
///
/// A placement a test seeded with both forms already is left as it is.
fn vault_placement(placement: &Value) -> Value {
    let mut placed = placement.clone();
    let Some(file) = placement["file"].as_str() else {
        return placed;
    };
    if !placement["logicalFile"].is_null() || !file.starts_with(ENCRYPTED_ROOT) {
        return placed;
    }
    let key = placement["key"].as_str().unwrap_or_default();
    placed["file"] = json!(vault_file(file));
    placed["key"] = json!(vault_key(file, key));
    placed["logicalFile"] = json!(file);
    placed["logicalKey"] = json!(key);
    for (field, twin, root, bucket, tag) in [
        (
            "public",
            "logicalPublic",
            "public/safix/",
            "public",
            "public",
        ),
        (
            "definitionRecord",
            "logicalRecord",
            "state/safix/definitions/",
            "state",
            "state",
        ),
        (
            "stampRecord",
            "logicalStamp",
            "state/safix/definitions/",
            "state",
            "stamps",
        ),
        (
            "audienceRecord",
            "logicalAudience",
            "state/safix/definitions/",
            "state",
            "audience",
        ),
    ] {
        let Some(readable) = placement[field].as_str() else {
            continue;
        };
        let logical = readable.strip_prefix(root).unwrap_or(readable);
        placed[field] = json!(format!("{bucket}/{}", opaque(tag, logical)));
        placed[twin] = json!(readable);
    }
    placed
}

/// A vault's disposable creation rules, in the shape `renderVaultRules`
/// (`modules/flake/safix/policy.nix`) renders rather than [`rules_block`]'s: no
/// header, no `Audience:` comment, no `keys:` anchors, one literal rule per
/// document and each one's recipients inline.
fn vault_rules_text(rules: &[(String, Vec<&str>)]) -> String {
    let rules: Vec<String> = rules
        .iter()
        .map(|(document, recipients)| {
            let mut rule = String::new();
            if Path::new(document).extension().is_some_and(|kind| kind == "age") {
                rule.push_str(
                    "  # Raw age recipient declaration for safix; not a SOPS operation or verified roster.\n",
                );
            }
            writeln!(
                rule,
                "  - path_regex: ^{}$\n    key_groups:\n      - age:",
                document.replace('.', "\\.")
            )
            .unwrap();
            for recipient in recipients {
                writeln!(rule, "          - {recipient}").unwrap();
            }
            rule
        })
        .collect();
    format!("creation_rules:\n{}", rules.join("\n"))
}

/// The creation rules, with the shared audience's granting the named anchors.
fn rules_block(shared_anchors: &[&str]) -> String {
    let mut rules = String::from("creation_rules:\n");
    rules.push_str("  - path_regex: ^secrets/safix/users/alice/[^/]*\\.yaml$\n");
    rules.push_str("    key_groups:\n      - age:\n          - *alice\n");
    rules.push_str("  - path_regex: ^secrets/safix/shared/alice,bob/[^/]*\\.yaml$\n");
    rules.push_str("    key_groups:\n      - age:\n");
    for anchor in shared_anchors {
        writeln!(rules, "          - *{anchor}").unwrap();
    }
    rules
}

/// The argument vector a run gets, carrying the acknowledgement where the
/// platform leaves nothing else.
///
/// `SAFIX_TEST_DISK_STAGING` says the caller accepts disk-backed staging — see
/// [`staging_root`], which reads it for the suite's own scratch directory. The
/// runtime needs telling the same fact separately, because it decides for itself
/// where a value may be staged and on a platform with no tmpfs nothing it would
/// stage into answers memory-backed: `safix_core::staging::memory_backed` reads
/// `statfs` for linux's tmpfs and ramfs and declines to guess at anything else.
/// Its answer there is a refusal naming this flag. So where the escape is in
/// force, a run of a verb that stages carries the acknowledgement, and the suite
/// exercises the platform's documented mode instead of two dozen copies of its
/// refusal.
///
/// The verbs are the places `Staging::establish` is reached from by a verb
/// that takes the flag — `edit`, `generate`, `enroll`, `rotate` in its minting
/// form, and `upload` in its `--to` form — so the list is closed by the runtime
/// rather than chosen. `rotate --dry-run` and `upload --directory` stage nothing
/// and refuse the flag, and `run` stages only file-shaped entries, whose tests
/// say so themselves. Every other verb refuses an option it does not know, or
/// worse reads it as a positional, which is why this is not a flag to add
/// blindly.
///
/// Inserted after the verb rather than before it, for two reasons that each
/// hold on their own: `generate` stops reading flags at its first positional, and
/// [`refuse_a_real_card`] and [`refuse_a_real_database`] identify a run by
/// `arguments.first()`, which anything prepended would disarm.
///
/// A vector already carrying the flag is returned untouched, which leaves the
/// acknowledged leg of `the_acknowledgement_is_the_only_way_past_the_refusal`
/// saying what it says. Its refusing leg needs a run *without* the flag and keeps
/// one: that drill names a directory the kernel calls disk-backed, and where no
/// mount table can be read none can be named, so it reports itself skipped on
/// exactly the platforms this escape is in force on.
fn acknowledged(arguments: &[&str]) -> Vec<String> {
    let given: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
    let stages = matches!(arguments.first(), Some(&"edit" | &"generate" | &"enroll"))
        || (arguments.first() == Some(&"rotate")
            && !arguments.contains(&"--dry-run")
            && !arguments.contains(&"--retire")
            && !arguments.contains(&"--accept-exposure")
            && !arguments.contains(&"--abandon"))
        || (arguments.first() == Some(&"upload") && arguments.contains(&"--to"));
    if std::env::var_os("SAFIX_TEST_DISK_STAGING").is_none()
        || !stages
        || arguments.contains(&safix_core::staging::ACKNOWLEDGEMENT)
    {
        return given;
    }
    let mut acknowledged = given;
    acknowledged.insert(1, safix_core::staging::ACKNOWLEDGEMENT.to_owned());
    acknowledged
}

/// Refuse an enrollment run that has not been pointed at the card stub.
///
/// A structural guard rather than a convention, because of what forgetting costs.
/// The machines this suite is developed on have the real `ykman`, the real age
/// plugin and a real password store on their path, and a hardware key in a reader
/// holding master identities for everything the fleet owns. A run that reached
/// those would provision a live card — a new PIN, a new PUK, a management key
/// nobody recorded — and there is no undoing it.
///
/// Every override the runtime reads for that surface has to be present and has to
/// name the stub. A test that builds its environment any way other than
/// [`Fixture::card_env`] fails here, loudly, before a process is spawned.
fn refuse_a_real_card(arguments: &[&str], extra: &[(&str, &str)]) {
    if arguments.first() != Some(&"enroll") {
        return;
    }
    for override_variable in [
        "SAFIX_YKMAN",
        "SAFIX_AGE_PLUGIN_YUBIKEY",
        "SAFIX_SECRET_TOOL",
        "SAFIX_KEEPASSXC_CLI",
    ] {
        let named = extra
            .iter()
            .find(|(variable, _)| *variable == override_variable)
            .map(|(_, value)| *value);
        assert_eq!(
            named,
            Some(card_stub()),
            "an enrollment run was not pointed at the card stub through \
             {override_variable}; it would have reached the real tool, and the card in \
             the reader is not a fixture. Build the environment with Fixture::card_env."
        );
    }
}

/// Refuse a sync or audit run that has not been pointed at the store stub.
///
/// The counterpart of [`refuse_a_real_card`], and it exists for the same reason
/// with a different loss at the end of it. The machines this suite is developed on
/// have the real `keepassxc-cli` and the operator's own 292 MB database, and a run
/// that reached it would edit or create entries in the fleet's root of trust. A
/// run whose database is anywhere but the fixture's own scratch directory is
/// refused here, loudly, before a process is spawned.
///
/// `sync` and `audit` both reach the keepassxc target — bare, or named — so both
/// are guarded the same way; `sync clan` and `audit clan` never touch a database
/// at all, real or fixture, and are exempt.
///
/// Both halves are checked, because either one alone would let the accident
/// through: the override has to name the stub, and the database the fixture
/// declares has to be under the scratch directory. A test that builds its
/// environment any way other than [`Fixture::store_env`] fails on the first, and
/// one that declares a database of its own fails on the second.
fn refuse_a_real_database(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    // A run narrowed to another target never opens a database, real or fixture,
    // so it is exempt the way `sync clan` always was. The bare form still
    // reaches keepassxc and is still guarded.
    let another_target = arguments.get(1).is_some_and(|word| {
        matches!(*word, "clan" | "pass" | "bitwarden" | "1password")
            || safix_core::target_report::StoreTarget::of(word).is_some()
    });
    let touches_keepassxc = matches!(arguments.first(), Some(&("sync" | "audit")))
        && !another_target
        && !arguments.contains(&"-h")
        && !arguments.contains(&"--help");
    if !touches_keepassxc {
        return;
    }
    let named = extra
        .iter()
        .find(|(variable, _)| *variable == "SAFIX_KEEPASSXC_CLI")
        .map(|(_, value)| *value);
    if std::env::var_os("SAFIX_TEST_STORE_MATRIX").is_some()
        && extra.contains(&("SAFIX_SHIM_TARGET", "keepassxc-cli"))
    {
        assert!(named == Some(shim()) || named == Some("/missing/client"));
        assert!(fixture.kdbx().is_file());
    } else {
        assert_eq!(
            named,
            Some(card_stub()),
            "expected the fixture database stub"
        );
    }

    let declared = std::fs::read_to_string(fixture.work.join("keepassxc.json")).unwrap_or_default();
    let scratch = fixture.work.to_string_lossy().into_owned();
    for word in declared.split('"') {
        let names_a_database = word
            .rsplit_once('.')
            .is_some_and(|(_, tail)| tail == "kdbx");
        assert!(
            !names_a_database || word.starts_with(&scratch),
            "a sync run declared the database '{word}', which is outside the fixture's own \
             scratch directory {scratch}. Declare Fixture::kdbx and nothing else."
        );
    }
}

/// Refuse a run reaching the secret-service target that could reach the
/// session bus of the machine running the suite.
///
/// A machine that develops this suite plausibly runs an unlocked desktop
/// keyring, and `secret-tool store` replaces an item without asking. The bus
/// is what reaches it, so the bus is what is checked: it must be a socket
/// inside the fixture's own scratch directory, where either nothing listens
/// ([`Fixture::secret_service_env`], with the stub) or a keyring
/// `secret_service_cli.rs` started for the test does. `SAFIX_SECRET_TOOL` must
/// be named too, so no run resolves `secret-tool` from the path by accident. A
/// bare `sync` or `audit` over a fixture declaring a secret-service mapping
/// reaches the target too, so it is guarded the same way as one naming it.
fn refuse_a_real_keyring(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    let declares = std::fs::read_to_string(fixture.work.join("stores.json"))
        .unwrap_or_default()
        .contains("\"secret-service\"");
    let reaches = match arguments.first() {
        Some(&("sync" | "audit")) => match arguments.get(1) {
            Some(&"secret-service") => true,
            None => declares,
            Some(word) if word.starts_with('-') => declares,
            Some(_) => false,
        },
        _ => false,
    } && !arguments.contains(&"-h")
        && !arguments.contains(&"--help");
    if !reaches {
        return;
    }
    let named = |variable: &str| {
        extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value)
    };
    assert!(
        named("SAFIX_SECRET_TOOL").is_some(),
        "a run reaching the secret-service target did not name SAFIX_SECRET_TOOL, so \
         it would have run whichever secret-tool the path holds. Build the environment \
         with Fixture::secret_service_env."
    );
    let scratch = format!("unix:path={}/", fixture.work.display());
    assert!(
        named("DBUS_SESSION_BUS_ADDRESS").is_some_and(|bus| bus.starts_with(&scratch)),
        "a run reaching the secret-service target did not point DBUS_SESSION_BUS_ADDRESS \
         at a socket inside the fixture's scratch directory {scratch}, so it could reach \
         the keyring of this machine's own session. Build the environment with \
         Fixture::secret_service_env."
    );
}

/// Refuse a sync or audit run that has not been pointed at the `pass` stub.
///
/// The counterpart of [`refuse_a_real_database`] for this target, and named for
/// the store rather than for a file because a `pass` store is a tree. The loss
/// at the end of it is the same shape: a machine that develops this suite
/// plausibly holds the operator's own `~/.password-store` and a gpg-agent that
/// would answer for it, and a run that reached them would replace entries in
/// somebody's own store — `pass insert --force` asks nothing, which is exactly
/// why the transport passes it.
///
/// Both halves are checked, because either one alone would let the accident
/// through: `SAFIX_PASS` has to name the stub, so a test that built its
/// environment any way other than [`Fixture::pass_env`] fails on the first; and
/// `PASSWORD_STORE_DIR` has to be under the fixture's own scratch directory, so
/// a run that would have inherited the operator's root — or resolved the tool's
/// own `$HOME/.password-store` default — fails on the second.
///
/// `sync` and `audit` both reach this target, bare or named, so both are
/// guarded; a run narrowed to another target reaches no store at all. A bare run
/// over a fixture declaring no mapping of this target is exempt, which is the
/// same rule [`refuse_a_real_onepassword`] carries and for its reason: such a
/// consumer reaches the store not at all, not even for the preflight, so there
/// is nothing for the guard to prevent and requiring the variables would make
/// every unrelated bare run carry them.
fn refuse_a_real_store(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    let named_target = arguments.get(1);
    let declares = std::fs::read_to_string(fixture.work.join("pass.json"))
        .unwrap_or_default()
        .contains("\"id\"");
    let touches_pass = match arguments.first() {
        Some(&("sync" | "audit")) => match named_target {
            Some(&"pass") => true,
            None => declares,
            Some(word) if word.starts_with('-') => declares,
            Some(_) => false,
        },
        _ => false,
    } && !arguments.contains(&"-h")
        && !arguments.contains(&"--help");
    if !touches_pass {
        return;
    }
    let named = |variable: &str| {
        extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value)
    };
    assert_eq!(
        named("SAFIX_PASS"),
        Some(pass_stub()),
        "a run reaching the pass target was not pointed at the pass stub through \
         SAFIX_PASS; it would have reached the real pass, and the store on this machine \
         is not a fixture. Build the environment with Fixture::pass_env."
    );
    let scratch = fixture.work.to_string_lossy().into_owned();
    let root = named("PASSWORD_STORE_DIR").unwrap_or_default();
    assert!(
        root.starts_with(&scratch),
        "a run reaching the pass target declared PASSWORD_STORE_DIR '{root}', which is \
         outside the fixture's own scratch directory {scratch}. Build the environment \
         with Fixture::pass_env, which points it at Fixture::pass_store."
    );
}

/// Refuse a sync or audit run that has not been pointed at the `bw` stub.
///
/// The counterpart of [`refuse_a_real_database`] for the vault, and the loss it
/// stands between is the largest of the four: a machine that develops this suite
/// plausibly holds a `bw` an operator logged into and left unlocked, and a run
/// that reached it would create or edit items in a person's own vault, or in a
/// fleet's. Nothing in a hermetic build could have reached it, and there is no
/// undo.
///
/// Three conditions rather than one, because each alone lets a different
/// accident through:
///
/// - `SAFIX_BW` has to name the stub, so a test that built its environment any
///   way other than [`Fixture::bitwarden_env`] fails on the first. This is the
///   condition that catches an override left unset, which is the accident that
///   reaches a real client.
/// - `BITWARDENCLI_APPDATA_DIR` has to be under the fixture's own scratch
///   directory, so a run that would have read — or written — the session and
///   local copy in the operator's own `~/.config/Bitwarden CLI` fails on the
///   second, even where the override did name the stub.
/// - A declared server has to be one that cannot be anybody's vault, so a
///   fixture that named a real deployment fails on the third.
///
/// The third condition admits a reserved documentation name as well as loopback,
/// which is one widening of the loopback-only rule and is deliberate: the
/// server-mismatch fixture has to declare a server the client does *not* report,
/// and `example.org` is guaranteed by RFC 2606 to resolve to nothing, so it can
/// no more be somebody's vault than `127.0.0.1` can. A declaration naming
/// anything else is refused.
///
/// `sync` and `audit` both reach this target — bare, or named — so both are
/// guarded; a run narrowed to another target reaches no client at all. A bare run
/// over a fixture declaring no mapping of this target is exempt, the rule
/// [`refuse_a_real_onepassword`] carries and for its reason: such a consumer
/// reaches the client not at all, not even for the status preflight.
fn refuse_a_real_vault(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    let named_target = arguments.get(1);
    let declaration =
        std::fs::read_to_string(fixture.work.join("bitwarden.json")).unwrap_or_default();
    let declares = declaration.contains("\"id\"");
    let touches_bitwarden = match arguments.first() {
        Some(&("sync" | "audit")) => match named_target {
            Some(&"bitwarden") => true,
            None => declares,
            Some(word) if word.starts_with('-') => declares,
            Some(_) => false,
        },
        _ => false,
    } && !arguments.contains(&"-h")
        && !arguments.contains(&"--help");
    if !touches_bitwarden {
        return;
    }
    let named = |variable: &str| {
        extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value)
    };
    assert_eq!(
        named("SAFIX_BW"),
        Some(bw_stub()),
        "a run reaching the bitwarden target was not pointed at the bw stub through \
         SAFIX_BW; it would have reached the real bw, and a client this machine holds \
         unlocked is not a fixture. Build the environment with Fixture::bitwarden_env."
    );
    let scratch = fixture.work.to_string_lossy().into_owned();
    let data = named("BITWARDENCLI_APPDATA_DIR").unwrap_or_default();
    assert!(
        data.starts_with(&scratch),
        "a run reaching the bitwarden target declared BITWARDENCLI_APPDATA_DIR '{data}', \
         which is outside the fixture's own scratch directory {scratch}; it would have \
         read the operator's own session and local copy. Build the environment with \
         Fixture::bitwarden_env."
    );
    let server = serde_json::from_str::<Value>(&declaration)
        .ok()
        .and_then(|held| held.get("server")?.as_str().map(str::to_owned));
    if let Some(server) = server {
        assert!(
            [
                "127.0.0.1",
                "localhost",
                "example.org",
                "example.com",
                "example.net"
            ]
            .iter()
            .any(|allowed| server.contains(allowed))
                || server.contains(".invalid"),
            "a run reaching the bitwarden target declared the server '{server}', which is \
             neither loopback nor a reserved documentation name. No fixture of this \
             repository names a server that could be anybody's vault."
        );
    }
}

/// Refuse a sync or audit run that has not been pointed at the `op` stub.
///
/// The counterpart of [`refuse_a_real_database`], with its own loss at the end
/// of it. A machine that develops this suite plausibly holds a real, signed-in
/// `op` and the operator's own vaults, and a run that reached them would create
/// or edit items in somebody's personal 1Password — or, with a service account
/// in the environment, in a fleet's. There is no undo for a value overwritten
/// there, and nothing in a hermetic build could have reached it.
///
/// Three halves, because each one alone would let the accident through: the
/// override has to name the stub, so a test that built its environment any way
/// other than [`Fixture::onepassword_env`] fails on the first; the token has to
/// be the fixture's own fake, so a run that inherited a real one from the
/// developing shell fails on the second; and `OP_ACCOUNT` has to be absent, so
/// a run that would resolve one of the operator's own accounts fails on the
/// third.
///
/// `sync` and `audit` both reach this target — bare, or named — so both are
/// guarded; a run narrowed to another target reaches no service at all. A bare
/// run over a fixture declaring no mapping of this target is exempt, and that is
/// the target's own rule rather than a hole: such a consumer reaches the service
/// not at all, not even for the session preflight, so there is nothing for the
/// guard to prevent and requiring the variable would make every unrelated bare
/// run carry it.
fn refuse_a_real_onepassword(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    let named_target = arguments.get(1);
    let declares = std::fs::read_to_string(fixture.work.join("onepassword.json"))
        .unwrap_or_default()
        .contains("\"id\"");
    let touches_onepassword = match arguments.first() {
        Some(&("sync" | "audit")) => match named_target {
            Some(&"1password") => true,
            None => declares,
            Some(word) if word.starts_with('-') => declares,
            Some(_) => false,
        },
        _ => false,
    } && !arguments.contains(&"-h")
        && !arguments.contains(&"--help");
    if !touches_onepassword {
        return;
    }
    let named = |variable: &str| {
        extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value)
    };
    // The stub, or a path inside the fixture's own scratch directory — which is
    // on tmpfs, is made per test and is removed on every exit path, so it cannot
    // be a real program. That second form is what the "the command could not be
    // run at all" refusal needs: it points the override at a name nothing is
    // installed under, and a guard admitting only the stub would make that
    // refusal untestable while preventing nothing.
    let scratch = fixture.work.to_string_lossy().into_owned();
    let pointed = named("SAFIX_OP");
    assert!(
        pointed == Some(op_stub()) || pointed.is_some_and(|named| named.starts_with(&scratch)),
        "a run reaching the 1password target was not pointed at the op stub through \
         SAFIX_OP, and not at a name inside the fixture's own scratch directory \
         either; it would have reached the real op, and the vaults this machine's \
         session can see are not fixtures. Build the environment with \
         Fixture::onepassword_env. It was pointed at {pointed:?}."
    );
    assert_eq!(
        named("OP_SERVICE_ACCOUNT_TOKEN"),
        Some(OP_FIXTURE_TOKEN),
        "a run reaching the 1password target did not carry the fixture's own fake \
         service-account token; whatever this shell holds would have been inherited. \
         Build the environment with Fixture::onepassword_env."
    );
    assert_eq!(
        named("OP_ACCOUNT"),
        None,
        "a run reaching the 1password target named an account through OP_ACCOUNT. \
         Fixture::onepassword_env deliberately sets none: an undeclared account is a \
         working configuration for this target, and naming one here would resolve an \
         account of the operator's."
    );
}

/// Each password-manager target a run may reach, the variable that points
/// safix at its command, and that command's stub.
fn manager_stubs() -> [(&'static str, &'static str, &'static str); 6] {
    [
        ("lastpass", "SAFIX_LPASS", lpass_stub()),
        ("protonpass", "SAFIX_PROTON_PASS", protonpass_stub()),
        ("dashlane", "SAFIX_DCLI", dcli_stub()),
        ("bws", "SAFIX_BWS", bws_stub()),
        ("passbolt", "SAFIX_PASSBOLT", passbolt_stub()),
        ("keeper", "SAFIX_KEEPER", keeper_stub()),
    ]
}

/// A structural guard against a run reaching a password manager's real command.
///
/// The machines this suite is developed on may have the operator's own `lpass`
/// logged in, and an `edit` there replaces a password without asking. A `sync`
/// or `audit` that names one of these targets, or a bare one over a fixture
/// declaring a mapping on it, must point the target's variable at its stub or
/// at a name inside the fixture's own scratch directory, which is what the
/// "the command could not be run" refusal needs and cannot be a real program.
fn refuse_a_real_manager(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    if !matches!(arguments.first(), Some(&("sync" | "audit")))
        || arguments.contains(&"-h")
        || arguments.contains(&"--help")
    {
        return;
    }
    let declared: Value = std::fs::read_to_string(fixture.work.join("stores.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let scratch = fixture.work.to_string_lossy().into_owned();
    for (word, variable, stub) in manager_stubs() {
        let mapped = declared[word]["mappings"]
            .as_array()
            .is_some_and(|mappings| !mappings.is_empty());
        let reaches = match arguments.get(1) {
            Some(named) if *named == word => true,
            None => mapped,
            Some(named) if named.starts_with('-') => mapped,
            Some(_) => false,
        };
        if !reaches {
            continue;
        }
        let pointed = extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value);
        assert!(
            pointed == Some(stub) || pointed.is_some_and(|named| named.starts_with(&scratch)),
            "a run reaching the {word} target was not pointed at its stub through \
             {variable}, nor at a name inside the fixture's own scratch directory; it \
             would have reached the real command, and the vault this machine's session \
             can see is not a fixture. It was pointed at {pointed:?}."
        );
    }
}

/// One list the fixture keeps for the modelled database, as lines.
fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn write_lines(path: &Path, lines: &[String]) {
    let mut sorted = lines.to_vec();
    sorted.sort();
    sorted.dedup();
    std::fs::write(path, sorted.join("\n") + "\n").unwrap();
}

/// One classic X25519 age identity, minted into a named file.
///
/// The proof's stand-in for a card: an ordinary identity, in a file of its own, so
/// that "the isolated source is what opened this" is a claim about one identity
/// rather than about whichever key happened to be reachable.
pub fn mint_identity(path: &Path) {
    mint_identity_of(identity_kind(), path);
}

/// [`mint_identity`], classic X25519 whatever kind the run's fixture identities
/// are: for a key that shares a raw age file with a classic recipient.
pub fn mint_classic_identity(path: &Path) {
    mint_identity_of(CLASSIC, path);
}

fn mint_identity_of(kind: &str, path: &Path) {
    run_to_success(
        keygen(kind).arg("-o").arg(path),
        "minting a stand-in identity",
    );
}

fn keygen(kind: &str) -> Command {
    let mut command = confined("age-keygen");
    if std::env::var_os("SAFIX_TEST_CLASSIC_ONLY").is_some() {
        assert_eq!(kind, CLASSIC);
    } else {
        command.arg(kind);
    }
    command
}

/// The `age-keygen` flag that mints a classic X25519 identity.
const CLASSIC: &str = "-pq=false";

/// The `age-keygen` flag naming the kind of identity every person in a fixture
/// holds: classic X25519, or hybrid post-quantum under
/// `SAFIX_TEST_IDENTITY_KIND=hybrid`. Read here and nowhere in the product.
pub fn identity_kind() -> &'static str {
    match std::env::var("SAFIX_TEST_IDENTITY_KIND").as_deref() {
        Ok("hybrid") => "-pq=true",
        Ok("classic") | Err(_) => CLASSIC,
        Ok(other) => panic!("SAFIX_TEST_IDENTITY_KIND is {other}, not hybrid or classic"),
    }
}

/// The recipient of an identity file.
pub fn recipient_of(path: &Path) -> String {
    capture(confined("age-keygen").arg("-y").arg(path))
}

/// A mode-700 scratch directory on tmpfs, unique to one fixture.
///
/// Verified rather than assumed: `/tmp` on the machines this runs on is
/// disk-backed, so a value staged there would outlive the test in a way removing
/// the directory does not undo.
fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let root = staging_root();
    let unique = format!(
        "safix-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let path = root.join(unique);
    std::fs::create_dir_all(&path).unwrap();
    permit_owner_only(&path);
    path
}

/// Where staged plaintext is allowed to live.
///
/// Where `/dev/shm` is not tmpfs and disk staging is acknowledged, a short
/// root is preferred over the temporary directory, because a fixture's paths
/// carry unix sockets: gpg-agent binds `S.gpg-agent.browser` inside a staged
/// gpg home, and darwin refuses a socket path longer than 103 bytes. A darwin
/// nix build's temporary directory is 40 bytes deep before the fixture adds its
/// own 50 and the runtime its staging root and home, which is 114 at the
/// socket. `<tmp>/safix-<uid>` keeps it under 100; it is used only when it is a
/// directory this user owns and nobody else can enter, and the temporary
/// directory is the answer otherwise.
///
/// Every answer is the path with its links resolved. darwin's `/tmp` and
/// `/var` are links into `/private`, git reports a repository by its resolved
/// path, and a fixture rooted at the link names one repository two ways: the
/// second macOS run refused identity paths and backup directories through the
/// link, wrote `.sops.yaml` rules no resolved path matched, and reported
/// paths that no longer read as relative to the repository.
fn staging_root() -> PathBuf {
    let shm = PathBuf::from("/dev/shm");
    if is_tmpfs(&shm) {
        let root = shm.join(format!("safix-tests-{}", user_id()));
        std::fs::create_dir_all(&root).unwrap();
        permit_owner_only(&root);
        return std::fs::canonicalize(&root).unwrap();
    }
    assert!(
        std::env::var_os("SAFIX_TEST_DISK_STAGING").is_some(),
        "/dev/shm is not tmpfs here and this suite stages plaintext. Set \
         SAFIX_TEST_DISK_STAGING=1 to accept disk-backed staging."
    );
    if let Ok(tmp) = std::fs::canonicalize("/tmp") {
        let short = tmp.join(format!("safix-{}", user_id()));
        if owned_and_private(&short) {
            return short;
        }
    }
    let temporary = std::env::temp_dir();
    std::fs::canonicalize(&temporary).unwrap_or(temporary)
}

/// Whether a variable names the operator's own directories, stores, agents or
/// accounts, which no program a test starts may inherit.
///
/// A prefix covers a whole tool, so a variable its next release adds is kept
/// out as well.
fn is_the_operators(variable: &str) -> bool {
    const NAMES: [&str; 7] = [
        "HOME",
        "GNUPGHOME",
        "GPG_AGENT_INFO",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "DBUS_SESSION_BUS_ADDRESS",
        "KUBECONFIG",
    ];
    const PREFIXES: [&str; 35] = [
        "XDG_",
        "PASSWORD_STORE_",
        "GOPASS_",
        "PASSAGE_",
        "SOPS_",
        "AGE_",
        "EJSON_",
        "AWS_",
        "AZURE_",
        "ARM_",
        "GOOGLE_",
        "GCLOUD_",
        "CLOUDSDK_",
        "SCW_",
        "VAULT_",
        "BAO_",
        "SETEC_",
        "OP_",
        "BW_",
        "BWS_",
        "LPASS_",
        "PROTON_PASS_",
        "DASHLANE_",
        "DCLI_",
        "PASSBOLT_",
        "KEEPER_",
        "FLY_",
        "CLOUDFLARE_",
        "CF_",
        "VERCEL_",
        "DOPPLER_",
        "INFISICAL_",
        "GITHUB_TOKEN",
        "GITLAB_",
        "HEROKU_",
    ];
    NAMES.contains(&variable) || PREFIXES.iter().any(|prefix| variable.starts_with(prefix))
}

/// A command for `program` that inherits none of the operator's own places.
///
/// Every program a test starts is built here, safix and the real tools alike:
/// a tool that takes its store from a variable the test did not think of would
/// otherwise open the store of whoever is running the suite. `HOME` is a path
/// under the suite's private root that nothing makes; a test whose tool needs
/// a home, a store or an agent sets its own afterwards.
pub fn confined(program: impl AsRef<std::ffi::OsStr>) -> Command {
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let mut command = Command::new(program);
    for (variable, _) in std::env::vars_os() {
        if variable.to_str().is_some_and(is_the_operators) {
            command.env_remove(&variable);
        }
    }
    command.env("HOME", HOME.get_or_init(|| staging_root().join("no-home")));
    command
}

/// A file of a test's own under the suite's private root.
pub fn scratch_file(name: &str, contents: &str) -> PathBuf {
    let path = staging_root().join(format!("{name}-{}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

/// Whether this process itself holds none of the operator's own places, for a
/// test that calls the runtime in its own process rather than starting safix.
///
/// A test cannot clean its own environment, so outside one this runs `test`
/// again under [`confined`] with `environment` added, holds that run to having
/// passed, and answers false: the caller then has nothing left to do.
pub fn confined_here(test: &str, environment: &[(&str, &str)]) -> bool {
    const INNER: &str = "SAFIX_TEST_CONFINED";
    if std::env::var(INNER).is_ok_and(|named| named == test) {
        return true;
    }
    let ran = confined(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(INNER, test)
        .envs(environment.iter().copied())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(
        ran.status.success() && said.contains("1 passed"),
        "the confined run of {test} did not pass:\n{said}"
    );
    false
}

/// Whether `path` is, or could be made, a real directory owned by this user
/// with no access for anyone else.
fn owned_and_private(path: &Path) -> bool {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    let _ = std::fs::DirBuilder::new().mode(0o700).create(path);
    let Ok(uid) = user_id().parse::<u32>() else {
        return false;
    };
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_dir() && metadata.uid() == uid && metadata.mode() & 0o777 == 0o700
    })
}

/// Whether a path is a tmpfs mount point, read from the kernel rather than
/// assumed from its name.
fn is_tmpfs(path: &Path) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return false;
    };
    mounts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let (_, point, kind) = (fields.next(), fields.next(), fields.next());
        point == path.to_str() && kind == Some("tmpfs")
    })
}

/// Nobody but the owner reads a directory plaintext is staged in.
fn permit_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

/// This process's user, for a staging directory nobody else can enter.
fn user_id() -> String {
    capture(Command::new("id").arg("-u"))
}

/// The sops a shim stands in front of, found the way the runtime finds it.
///
/// A shim that resolved `sops` by name would find itself, because the fixture
/// puts it on the runtime's `PATH` under that name.
pub fn real_sops() -> String {
    binary_on_path("sops")
}

/// The git a shim stands in front of, found the way the runtime finds it.
///
/// A shim that resolved `git` by name would find itself, because the fixture
/// puts it on the runtime's `PATH` under that name — see
/// `tests/support/git-shim.rs`.
pub fn real_git() -> String {
    binary_on_path("git")
}

/// The first `name` found on this process's own `PATH`.
fn binary_on_path(name: &str) -> String {
    std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join(name))
                .find(|candidate| candidate.is_file())
        })
        .map_or_else(
            || {
                panic!(
                    "{name} is not on PATH: {}",
                    std::env::var("PATH").unwrap_or_default()
                )
            },
            |path| path.display().to_string(),
        )
}

/// The master of a new pseudo-terminal, held by this process alone.
///
/// Close-on-exec, or every program a run executes would inherit it, and could
/// type into the terminal the run is on and read what is shown there. On Linux
/// the flag is set as the master is opened, because another test's thread may
/// be starting a program at any moment; elsewhere `openpt` takes no such flag
/// and it is set just after.
pub fn terminal_master() -> std::os::fd::OwnedFd {
    use rustix::pty::{OpenptFlags, grantpt, openpt, unlockpt};

    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    #[cfg(target_os = "linux")]
    let flags = flags | OpenptFlags::CLOEXEC;
    let master = openpt(flags).expect("no pseudo-terminal");
    #[cfg(not(target_os = "linux"))]
    rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC)
        .expect("could not mark the pseudo-terminal close-on-exec");
    grantpt(&master).expect("could not grant the pseudo-terminal");
    unlockpt(&master).expect("could not unlock the pseudo-terminal");
    master
}

/// A terminal, opened without making it this process's controlling one, and
/// close-on-exec: a program gets it as a standard stream or not at all.
pub fn open_without_claiming(path: &Path) -> std::fs::File {
    use rustix::fs::{Mode, OFlags, open};

    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let opened = open(path, flags, Mode::empty())
        .unwrap_or_else(|cause| panic!("{} could not be opened: {cause}", path.display()));
    std::fs::File::from(opened)
}

/// How tall the pseudoterminal a picker is driven on is.
///
/// Fixed rather than inherited, so the geometry a test reads off a frame is a
/// statement about the runtime and not about the window the suite was run in.
pub const PICKER_ROWS: u16 = 40;

/// How wide it is.
///
/// Wider than the eight-column table over the fixture's own names and paths,
/// because the runtime cuts a line to the terminal's width rather than letting
/// it wrap.
pub const PICKER_COLUMNS: u16 = 200;

/// How long a picker run is given before it is ended for hanging.
const PICKER_DEADLINE: &str = "20";

/// How long each group of keystrokes is followed by nothing.
///
/// Longer than the runtime's own quiet period, so a group followed by this is
/// a highlight that came to rest and a key sent inside one is a highlight that
/// moved on.
const PICKER_REST: std::time::Duration = std::time::Duration::from_millis(500);

/// How long one keystroke inside a group is followed by nothing.
///
/// Shorter than the runtime's quiet period, so a group's keys reach the picker
/// as separate reads without a rest between any two of them. That separation
/// is what makes the quiet period the only thing suppressing a decrypt per
/// movement: the draw loop settles once per read, so keys arriving in one read
/// would be held apart by the read boundary whatever the quiet period were.
const PICKER_KEY_GAP: std::time::Duration = std::time::Duration::from_millis(50);

/// How one picker run is driven.
#[derive(Default)]
pub struct Pick<'a> {
    /// The arguments after `safix`.
    pub arguments: &'a [&'a str],
    /// What is typed at it: one group per rest, and inside a group one write
    /// per key, so a test can distinguish moving from resting.
    pub keystrokes: &'a [&'a [&'a str]],
    /// Whether a refusal is rendered with its code.
    pub graphical: bool,
    /// A signal, and how many seconds into the run it is sent.
    pub interrupt: Option<(&'a str, &'a str)>,
    /// Something in the environment the fixture does not set: an editor, a
    /// recording sops.
    pub extra: &'a [(&'a str, &'a str)],
    /// Text the picker must have drawn since the previous group was sent
    /// before a group is sent, one slot per group of `keystrokes`; a missing
    /// or `None` slot sends the group after the previous group's rest alone.
    ///
    /// A rest is a duration on this side and an elapsed quiet period on the
    /// run's side, and the two drift apart when the run is starved: keys meant
    /// for after a decryption arrive before it, and the decryption the test
    /// counts never happens; keys meant to be read one group at a time arrive
    /// in one read, and the frame between them is never drawn. Waiting for what
    /// the previous group draws keeps the groups in the order the test
    /// describes whatever the load.
    ///
    /// Only what was drawn after the previous group went counts, so a state the
    /// run returns to — a query typed, changed and changed back — is waited for
    /// each time rather than found in a frame from before.
    pub drawn_before: &'a [Option<&'a str>],
    /// Keys typed while the run is held before it is ready, sent before
    /// `keystrokes`.
    pub held: Option<Held<'a>>,
    /// Whether standard error is the terminal too, so a prompt the run writes
    /// there is drawn where `drawn_before` can wait for it.
    pub prompts_on_terminal: bool,
    /// How long the run is given before it is ended for hanging, in seconds,
    /// for a run that does work no keystroke waits on, such as an scrypt
    /// decryption on a loaded machine; `None` is the picker's own deadline.
    pub deadline: Option<&'a str>,
}

/// Keys typed at a run that is held at a known point before it is ready, which
/// is how a test types ahead without timing anything.
pub struct Held<'a> {
    /// What is typed while the run is held.
    pub keystrokes: &'a str,
    /// Whether the run has reached the point it is held at.
    pub reached: &'a dyn Fn() -> bool,
    /// Let the run go on, once the terminal has taken the keys; `None` for keys
    /// that end the run where it is held.
    pub release: Option<&'a dyn Fn()>,
}

/// [`Fixture::held_nix`]: the program to put in `SAFIX_NIX`, whether a run has
/// reached it, and the release.
pub struct HeldNix {
    /// What `SAFIX_NIX` names.
    pub program: String,
    reached: PathBuf,
    release: PathBuf,
}

impl HeldNix {
    /// Whether a run is waiting in its first evaluation.
    pub fn reached(&self) -> bool {
        self.reached.exists()
    }

    /// Let the waiting evaluation answer.
    pub fn release(&self) {
        std::fs::write(&self.release, "").unwrap();
    }

    /// Hold the next run's first evaluation as this held the last one's.
    pub fn rearm(&self) {
        for marker in [&self.reached, &self.release] {
            let _ = std::fs::remove_file(marker);
        }
    }
}

/// How long a group waits for the text it was told to wait for before it is
/// sent anyway, leaving the test's own assertion to report what was missing.
/// A run that closes the terminal first ends the wait at once; see
/// [`type_at`].
const PICKER_DRAW_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// What the run has drawn so far, and whether it has closed the terminal,
/// shared between the thread reading the master and the one typing at it.
#[derive(Default)]
struct Drawn {
    seen: std::sync::Mutex<Vec<u8>>,
    grew: std::sync::Condvar,
    /// Set, under `seen`'s lock, once the master's reads have ended: every
    /// description of the slave is closed and the run will draw nothing more.
    ended: std::sync::atomic::AtomicBool,
}

impl Drawn {
    fn read_from(
        master: std::os::fd::OwnedFd,
    ) -> (std::sync::Arc<Self>, std::thread::JoinHandle<()>) {
        let drawn = std::sync::Arc::new(Self::default());
        let shared = std::sync::Arc::clone(&drawn);
        let reader = std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            loop {
                match rustix::io::read(&master, &mut buffer) {
                    Ok(0) | Err(rustix::io::Errno::IO) => break,
                    Ok(read) => shared.extend(&buffer[..read]),
                    Err(rustix::io::Errno::INTR) => (),
                    Err(cause) => panic!("the terminal cannot be read: {cause}"),
                }
            }
            shared.end();
        });
        (drawn, reader)
    }

    fn extend(&self, bytes: &[u8]) {
        self.seen.lock().unwrap().extend_from_slice(bytes);
        self.grew.notify_all();
    }

    /// Record that the run has closed the terminal.
    fn end(&self) {
        let _seen = self.seen.lock().unwrap();
        self.ended.store(true, std::sync::atomic::Ordering::SeqCst);
        self.grew.notify_all();
    }

    /// Whether the run has closed the terminal.
    fn ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many bytes have been drawn so far.
    fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    // A review evaluates a real flake before the prompt. Never block reading
    // stdout from a child that is still waiting for a reply after the deadline.
    fn wait_for_review(&self, child: &mut Child, from: usize) -> bool {
        let started = std::time::Instant::now();
        if self.wait_until("[y/N] ", from, std::time::Duration::from_secs(180)) {
            eprintln!("review prompt after {:?}", started.elapsed());
            return true;
        }
        if !self.ended() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("review timed out waiting for a prompt or exit");
        }
        false
    }

    /// Block until `text` has been drawn after the first `from` bytes, the
    /// run closes the terminal, or the deadline passes.
    fn wait_for(&self, text: &str, from: usize) -> bool {
        self.wait_until(text, from, PICKER_DRAW_DEADLINE)
    }

    fn wait_until(&self, text: &str, from: usize, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut seen = self.seen.lock().unwrap();
        while !String::from_utf8_lossy(seen.get(from..).unwrap_or_default()).contains(text) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() || self.ended() {
                return false;
            }
            seen = self.grew.wait_timeout(seen, left).unwrap().0;
        }
        true
    }

    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// What a picker run left behind.
pub struct Picked {
    /// The run's own status and streams.
    pub run: Run,
    /// Everything that reached the terminal, read from the master end.
    pub drawn: String,
    /// Whether the terminal's attributes after the run are the ones it had
    /// before.
    pub restored: bool,
}

/// `setsid`, which is how a run gets a session of its own and no controlling
/// terminal. linux only: darwin ships no `setsid`, and the tests that lead a
/// session without a terminal are linux-only for that reason.
fn session_of_its_own() -> String {
    binary_on_path("setsid")
}

/// The runtime's own session leader, to which the program after `--` is
/// appended as an absolute path: it starts a session, makes its standard input
/// — the test's pseudoterminal — that session's controlling terminal, and
/// executes the program in its place, or exits 125 having executed nothing.
///
/// Unconditional, unlike [`detached`]: a picker opens `/dev/tty`, and the only
/// way that resolves to the terminal a test allocated — rather than to the
/// developer's keyboard, or to nothing at all in a build sandbox — is for the
/// run to lead a session that has claimed it. This is `setsid --ctty` without
/// `setsid`, which darwin does not ship, and it is the same entry point the
/// runtime puts in front of every card tool, so the suite runs one leader on
/// every platform rather than a different one per platform.
fn claiming_the_terminal() -> Command {
    let mut command = confined(safix());
    command.arg(safix_core::enroll::pty::SESSION_WORD).arg("--");
    command
}

/// Type at a picker, one group per rest and one write per key.
///
/// The first group is sent without waiting for the picker to draw, the way a
/// person's typing that arrives before a program is ready waits in the
/// terminal's own buffer; a test that needs its keys read one at a time asks
/// for an empty first group, whose rest is the picker's chance to start.
///
/// Each group is followed by a pause longer than the runtime's quiet period
/// and each key inside a group by one shorter than it, which is how a test
/// distinguishes moving through entries from coming to rest on one: a group
/// boundary is a rest, and a key boundary is not.
///
/// A group with text in its `drawn_before` slot is held until the run has
/// drawn that text since the previous group was sent; see
/// [`Pick::drawn_before`].
///
/// Nothing is typed at a run seen to have closed the terminal: the keys left
/// have nobody to read them, and darwin refuses a write to a master whose
/// slave is closed with `EIO`, which would end the test on the write rather
/// than on the assertion about how the run ended. A run that ended before its
/// keys is reported by the test's own assertions on what it left.
fn type_at(
    terminal: &mut std::fs::File,
    keystrokes: &[&[&str]],
    drawn_before: &[Option<&str>],
    drawn: &Drawn,
) {
    let mut sent = 0;
    for (number, group) in keystrokes.iter().enumerate() {
        if let Some(Some(text)) = drawn_before.get(number) {
            drawn.wait_for(text, sent);
        }
        sent = drawn.len();
        for (index, key) in group.iter().enumerate() {
            if index > 0 {
                std::thread::sleep(PICKER_KEY_GAP);
            }
            if drawn.ended() {
                return;
            }
            terminal.write_all(key.as_bytes()).expect(
                "the keystrokes cannot be written; an EIO here is the run closing \
                 the terminal between the last check and this write",
            );
            terminal.flush().expect("the keystrokes cannot be flushed");
        }
        std::thread::sleep(PICKER_REST);
    }
}

/// Type [`Held::keystrokes`] at a run held before its picker is ready, then
/// let it go.
///
/// The keys go only once the run is seen to have reached the point it is held
/// at, and the run goes on only once the terminal has taken them: the line
/// discipline processes what the master is sent on a work queue of its own,
/// and a run released before that could change the terminal's mode under keys
/// the test means to have arrived before the change. Taken is either of the two
/// things the line discipline can do with them — queue them for a read, or
/// echo them onto the screen — so the wait ends the same way whichever mode
/// the run left the terminal in.
fn type_while_held(terminal: &mut std::fs::File, held: &Held<'_>, slave: &Path, drawn: &Drawn) {
    let deadline = std::time::Instant::now() + PICKER_DRAW_DEADLINE;
    while !(held.reached)() {
        assert!(
            std::time::Instant::now() < deadline,
            "the run did not reach the point it was to be held at within \
             {PICKER_DRAW_DEADLINE:?}"
        );
        std::thread::sleep(INTERRUPT_POLL);
    }
    let before = drawn.len();
    terminal
        .write_all(held.keystrokes.as_bytes())
        .expect("the keystrokes cannot be written");
    terminal.flush().expect("the keystrokes cannot be flushed");
    let Some(release) = held.release else {
        return;
    };
    let queue = open_without_claiming(slave);
    while rustix::io::ioctl_fionread(&queue).unwrap_or(0) == 0
        && drawn.len() == before
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(INTERRUPT_POLL);
    }
    release();
}

/// `setsid`, when this process has a controlling terminal and so would hand one
/// to the command.
///
/// A build sandbox has none and this is `None` there, which is the branch the
/// checks exercise. On a developer's terminal the command would read a prompt or a
/// confirmation from `/dev/tty` rather than from the standard input the test
/// wrote, so the run is detached into its own session first — including the
/// pseudoterminal runs, where a `/dev/tty` that opened would be the developer's
/// keyboard and not the terminal the test allocated.
fn detached() -> Option<PathBuf> {
    if std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .is_err()
    {
        return None;
    }
    let found = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|directory| directory.join("setsid"))
            .find(|candidate| candidate.is_file())
    });
    assert!(
        found.is_some(),
        "this terminal would answer the command's prompt instead of the test. \
         Run the suite where there is no controlling terminal, or install setsid."
    );
    found
}

/// Feed a run its standard input, then collect what it left on each stream.
fn finish(mut child: Child, stdin: Option<&str>) -> Run {
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let _ = pipe.write_all(text.as_bytes());
        let _ = pipe.flush();
        drop(pipe);
    }
    let output = child
        .wait_with_output()
        .expect("the command did not finish");
    Run {
        code: output.status.code(),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Which session a run on a terminal is started in.
#[derive(Clone, Copy)]
enum Session<'a> {
    /// This process's own.
    Shared,
    /// A session of its own where this process has a controlling terminal,
    /// so the run cannot reach it; this process's own otherwise.
    Detached,
    /// A session of its own, always, led by the run and with no controlling
    /// terminal.
    Leading,
    /// A session of its own, led by the run, whose controlling terminal is the
    /// pseudo-terminal on its standard input.
    Controlled,
    Review,
    Dialogue(&'a [(&'a str, &'a str)]),
}

/// Whom [`Fixture::interrupt_when`] sends its signal to.
#[derive(Clone, Copy)]
pub enum Addressee<'a> {
    /// The run's whole process group: the runtime and every child it has.
    Group,
    /// The runtime alone, and then this, before the run is waited for: how a
    /// test releases a fragment it held in its window once the signal is
    /// pending, so the window lasts until the signal rather than for however
    /// long the fragment was written to wait.
    CommandThen(&'a dyn Fn()),
}

/// How long [`Fixture::interrupt_when`] waits for a run to reach its window.
///
/// Generous, because the cost of a run that is merely slow on a loaded machine
/// is this wait, and the cost of a run that will never get there is a failure
/// that names the window rather than a hang.
const INTERRUPT_WINDOW_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// How often [`Fixture::interrupt_when`] looks for the window.
const INTERRUPT_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// Every process descended from this one, read from each of its threads'
/// `children` in `/proc`.
#[cfg(target_os = "linux")]
pub fn descendants(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut pending = vec![pid];
    while let Some(parent) = pending.pop() {
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for child in children
                .split_whitespace()
                .filter_map(|word| word.parse::<u32>().ok())
            {
                found.push(child);
                pending.push(child);
            }
        }
    }
    found
}

/// Every process descended from this one that runs a program named `name`, as
/// the kernel names it: the program's file name cut to fifteen bytes.
#[cfg(target_os = "linux")]
pub fn descendants_named(pid: u32, name: &str) -> Vec<u32> {
    descendants(pid)
        .into_iter()
        .filter(|child| {
            std::fs::read_to_string(format!("/proc/{child}/comm"))
                .is_ok_and(|comm| comm.trim_end() == name)
        })
        .collect()
}

/// What the system's `pgrep` lists for `arguments`, one line per process.
///
/// darwin has no `/proc`, and `/bin/ps` is setuid there: a process inside a
/// darwin nix build is refused permission to execute it, which the first
/// macOS run of the suite showed as `Operation not permitted`. `pgrep` reads
/// the same kernel table through `sysctl` and is an ordinary executable at
/// `/usr/bin/pgrep`. It exits 1 having matched nothing, which is an empty
/// list; anything else but 0 is a failure to read the table.
#[cfg(not(target_os = "linux"))]
fn pgrep(arguments: &[&str]) -> Vec<String> {
    let listed = confined("/usr/bin/pgrep")
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|cause| panic!("/usr/bin/pgrep {arguments:?} could not be run: {cause}"));
    assert!(
        matches!(listed.status.code(), Some(0 | 1)),
        "/usr/bin/pgrep {arguments:?} exited {:?}: {}",
        listed.status.code(),
        String::from_utf8_lossy(&listed.stderr)
    );
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Every process descended from this one with the name the kernel knows it
/// by, one generation of children per `pgrep -l -P`.
///
/// One call per generation and none per process, because a window the suite
/// interrupts in can be shorter than a few process spawns: the second macOS
/// run's `a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption`
/// did not see the sops it waited for in 120 seconds when each name cost a
/// `pgrep` of its own.
#[cfg(not(target_os = "linux"))]
fn named_descendants(pid: u32) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    let mut generation = vec![pid];
    while !generation.is_empty() {
        let parents = generation
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let children: Vec<(u32, String)> = pgrep(&["-l", "-P", &parents])
            .iter()
            .filter_map(|line| {
                let (id, name) = line.trim().split_once(' ')?;
                Some((id.parse().ok()?, name.to_owned()))
            })
            .collect();
        generation = children.iter().map(|(id, _)| *id).collect();
        found.extend(children);
    }
    found
}

/// Every process descended from this one.
#[cfg(not(target_os = "linux"))]
pub fn descendants(pid: u32) -> Vec<u32> {
    named_descendants(pid)
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

/// Every process descended from this one that runs a program named `name`, as
/// darwin's kernel names it: the program's file name cut to sixteen bytes.
#[cfg(not(target_os = "linux"))]
pub fn descendants_named(pid: u32, name: &str) -> Vec<u32> {
    named_descendants(pid)
        .into_iter()
        .filter_map(|(id, program)| (program == name).then_some(id))
        .collect()
}

/// Whether a process descended from this one runs a program named `name`.
pub fn has_descendant_named(pid: u32, name: &str) -> bool {
    !descendants_named(pid, name).is_empty()
}

/// Kill these processes, which is how a test lets a fragment holding in
/// `sleep` go on once it has been signalled.
///
/// The pids are the ones the test saw in its window rather than a fresh look
/// at the run's descendants, because a runtime that exits on the signal leaves
/// its fragment to be reparented, and a fragment no longer descended from the
/// run would otherwise hold its output pipes open for its whole fallback.
/// `SIGKILL` reaches the `sleep` alone, not the shell waiting on it; a fragment
/// runs under `set -e`, so it holds in `sleep 300 || :` to carry on with its
/// next line, which is the behaviour it was written to show.
pub fn kill_processes(pids: &[u32]) {
    for pid in pids {
        if let Some(pid) = i32::try_from(*pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
}

/// One of a child's output pipes, read to its end on a thread of its own so
/// that a run filling it cannot stall while this process watches for
/// something else.
fn drain_on_a_thread(
    pipe: Option<impl std::io::Read + Send + 'static>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut collected = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut collected);
        }
        collected
    })
}

/// One command's standard output, as trimmed text.
fn capture(command: &mut Command) -> String {
    String::from_utf8_lossy(&capture_bytes(command))
        .trim_end_matches('\n')
        .to_owned()
}

/// One command's standard output, verbatim.
fn capture_bytes(command: &mut Command) -> Vec<u8> {
    let output = command.output().expect("could not run the command");
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Run a command that has nothing to say.
fn run_to_success(command: &mut Command, what: &str) {
    let output = command.output().expect("could not run the command");
    assert!(
        output.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Write one fixture document.
fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

/// The first file under a root holding this text, if any.
fn search(root: &Path, needle: &str) -> Option<PathBuf> {
    let mut found = Vec::new();
    collect(root, &mut found, &|_| true);
    found.into_iter().find(|path| {
        std::fs::read(path).is_ok_and(|bytes| {
            bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        })
    })
}

/// Every file under a root whose name the predicate accepts.
fn collect(root: &Path, found: &mut Vec<PathBuf>, accept: &dyn Fn(&str) -> bool) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some(".git") {
                continue;
            }
            collect(&path, found, accept);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(accept)
        {
            found.push(path);
        }
    }
}

/// Fail a run that reaches a registered store target without naming its tool.
///
/// The others are guarded by where they point; a target in
/// [`stubbed::VARIABLES`] is reached through one command, so naming the command
/// is what keeps a run off the operator's own store. A bare `sync` or `audit`
/// over a fixture declaring the target reaches it too.
fn refuse_a_real_tool(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    if !matches!(arguments.first(), Some(&("sync" | "audit")))
        || arguments.contains(&"-h")
        || arguments.contains(&"--help")
    {
        return;
    }
    let declared = std::fs::read_to_string(fixture.work.join("stores.json")).unwrap_or_default();
    for (target, variable) in stubbed::VARIABLES {
        let reaches = match arguments.get(1) {
            Some(word) if !word.starts_with('-') => *word == target,
            _ => declared.contains(&format!("\"{target}\"")),
        };
        assert!(
            !reaches || extra.iter().any(|(held, _)| *held == variable),
            "a run reaching the {target} target did not name {variable}, so it would \
             have run whichever tool the path holds"
        );
    }
}

/// Refuse a sync or audit run that declares a secret server or a cloud secret
/// store and has not pointed its client at that store's stub.
///
/// A machine that develops this suite plausibly holds a `bao`, `vault` or
/// cloud client an operator authenticated, and a run that reached it would
/// write into a real server or account. So a run is held to the stub for every
/// such target the fixture declares, whether or not the run names the target:
/// a bare `safix sync` reaches them all.
fn refuse_a_real_secret_server(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) {
    if !matches!(arguments.first(), Some(&("sync" | "audit")))
        || arguments.contains(&"-h")
        || arguments.contains(&"--help")
    {
        return;
    }
    let declared: Value = std::fs::read_to_string(fixture.work.join("stores.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let named = |variable: &str| {
        extra
            .iter()
            .find(|(held, _)| *held == variable)
            .map(|(_, value)| *value)
    };
    let scratch = fixture.work.to_string_lossy().into_owned();
    for (word, variable, stub, spool) in secret_server_stubs() {
        if declared.get(word).is_none() {
            continue;
        }
        assert_eq!(
            named(variable),
            Some(stub),
            "a run declaring the {word} target did not point {variable} at its stub; it \
             would have reached a real client and whatever it is authenticated to. Build \
             the environment with the fixture's env method for {word}."
        );
        let held = named(spool).unwrap_or_default();
        assert!(
            held.starts_with(&scratch),
            "a run declaring the {word} target named {spool} '{held}', which is outside \
             the fixture's scratch directory {scratch}."
        );
    }
}

/// Each guarded target's word, the variable naming its client, the stub that
/// variable must name, and the variable naming the stub's spool.
fn secret_server_stubs() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![
        (
            "openbao",
            "SAFIX_OPENBAO",
            bao_stub(),
            "SAFIX_BAO_STUB_SPOOL",
        ),
        (
            "hashicorp-vault",
            "SAFIX_HASHICORP_VAULT",
            bao_stub(),
            "SAFIX_BAO_STUB_SPOOL",
        ),
        (
            "aws-secrets-manager",
            "SAFIX_AWS",
            aws_stub(),
            "SAFIX_AWS_STUB_SPOOL",
        ),
        (
            "aws-parameter-store",
            "SAFIX_AWS",
            aws_stub(),
            "SAFIX_AWS_STUB_SPOOL",
        ),
        (
            "google-secret-manager",
            "SAFIX_GCLOUD",
            cloud_stub("GCLOUD"),
            "SAFIX_GCLOUD_STUB_SPOOL",
        ),
        (
            "azure-key-vault",
            "SAFIX_AZ",
            cloud_stub("AZ"),
            "SAFIX_AZ_STUB_SPOOL",
        ),
        (
            "scaleway-secret-manager",
            "SAFIX_SCW",
            cloud_stub("SCW"),
            "SAFIX_SCW_STUB_SPOOL",
        ),
        (
            "doppler",
            "SAFIX_DOPPLER",
            doppler_stub(),
            "SAFIX_DOPPLER_STUB_SPOOL",
        ),
        (
            "infisical",
            "SAFIX_INFISICAL",
            infisical_stub(),
            "SAFIX_INFISICAL_STUB_SPOOL",
        ),
        ("fly", "SAFIX_CURL", curl_stub(), "SAFIX_CURL_STUB_SPOOL"),
        (
            "cloudflare",
            "SAFIX_CURL",
            curl_stub(),
            "SAFIX_CURL_STUB_SPOOL",
        ),
        (
            "cloudflare-worker",
            "SAFIX_CURL",
            curl_stub(),
            "SAFIX_CURL_STUB_SPOOL",
        ),
        ("vercel", "SAFIX_CURL", curl_stub(), "SAFIX_CURL_STUB_SPOOL"),
        ("gitlab", "SAFIX_CURL", curl_stub(), "SAFIX_CURL_STUB_SPOOL"),
        ("heroku", "SAFIX_CURL", curl_stub(), "SAFIX_CURL_STUB_SPOOL"),
    ]
}
