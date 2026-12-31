//! Oracles for the readers this crate wrote itself over bytes someone other
//! than the operator can influence.
//!
//! One function per target takes raw bytes, runs the reader on them and
//! asserts what a right answer looks like. Three drivers call the same
//! function: a property test with a fixed seed in this crate's unit tests, a
//! replay of every committed input under `fuzz/corpus/<target>/` and
//! `fuzz/regressions/<target>/`, and a libFuzzer target in the `fuzz` crate,
//! which sits outside the workspace. A finding from any driver is therefore a
//! finding of the same assertion.
//!
//! Compiled for this crate's own tests and under `cfg(fuzzing)`, the flag
//! `cargo fuzz` passes to every crate it builds. Hidden from the documentation
//! and outside any compatibility promise: it exists to be called by the fuzz
//! crate, and the readers it calls keep the visibility they had.
//!
//! [`INVENTORY`] is the table `openspec/specs/parser-assurance` asks for, and
//! the committed input directories are checked against it.

pub mod access_log;
pub mod age_header;
pub mod audience_record;
pub mod base64;
pub mod bech32;
pub mod composed_template;
pub mod declaration_file;
pub mod definition_record;
pub mod der;
pub mod dotenv_import;
pub mod git_ident;
pub mod gpg_listing;
pub mod key_format;
pub mod keychain_password;
pub mod mountinfo;
pub mod openssh_key;
pub mod pass_body;
pub mod pem_armour;
pub mod provider_frame;
pub mod provider_request;
pub mod reason_text;
pub mod roster;
pub mod runtime_dir;
pub mod secret_stream;
#[cfg(test)]
mod sha256;
pub mod sops_metadata;
pub mod ssh_tag;
pub mod stamp_record;
pub mod statement;
pub mod stored_value;
pub mod template;

#[cfg(test)]
mod replay;

/// The marker planted in every value a value-handling target generates.
///
/// Spelled in two halves so that a search of the tree for the whole string
/// finds only the places it leaked to.
pub const CANARY: &str = concat!("SAFIX_FUZZ_", "CANARY_DO_NOT_LOG");

/// One row of the inventory.
pub struct Target {
    /// The target's name: its module here, its corpus directory, and its
    /// libFuzzer binary when it has one.
    pub name: &'static str,
    /// How many cases the property test generates on every check.
    pub cases: u32,
    /// Whether committed inputs under `fuzz/` are replayed for this target.
    pub replayed: bool,
    /// The oracle this crate replays inputs through, or nothing when the
    /// reader lives in another crate, which replays its own.
    pub oracle: Option<fn(&[u8])>,
}

/// Every reader with a target, in the order the design's table lists them.
pub const INVENTORY: &[Target] = &[
    Target {
        name: "age_header",
        cases: 64,
        replayed: true,
        oracle: Some(age_header::oracle),
    },
    Target {
        name: "base64",
        cases: 64,
        replayed: true,
        oracle: Some(base64::oracle),
    },
    Target {
        name: "sha256",
        cases: 64,
        replayed: false,
        oracle: None,
    },
    Target {
        name: "ssh_tag",
        cases: 64,
        replayed: true,
        oracle: Some(ssh_tag::oracle),
    },
    Target {
        name: "pem_armour",
        cases: 64,
        replayed: true,
        oracle: Some(pem_armour::oracle),
    },
    Target {
        name: "mountinfo",
        cases: 64,
        replayed: true,
        oracle: Some(mountinfo::oracle),
    },
    Target {
        name: "sops_metadata",
        cases: 64,
        replayed: true,
        oracle: Some(sops_metadata::oracle),
    },
    Target {
        name: "stored_value",
        cases: 64,
        replayed: true,
        oracle: Some(stored_value::oracle),
    },
    Target {
        name: "template",
        cases: 64,
        replayed: true,
        oracle: Some(template::oracle),
    },
    Target {
        name: "runtime_dir",
        cases: 64,
        replayed: true,
        oracle: Some(runtime_dir::oracle),
    },
    Target {
        name: "audience_record",
        cases: 64,
        replayed: true,
        oracle: Some(audience_record::oracle),
    },
    Target {
        name: "stamp_record",
        cases: 64,
        replayed: true,
        oracle: Some(stamp_record::oracle),
    },
    Target {
        name: "definition_record",
        cases: 64,
        replayed: true,
        oracle: Some(definition_record::oracle),
    },
    Target {
        name: "pass_body",
        cases: 64,
        replayed: true,
        oracle: Some(pass_body::oracle),
    },
    Target {
        name: "gpg_listing",
        cases: 64,
        replayed: true,
        oracle: Some(gpg_listing::oracle),
    },
    Target {
        name: "keychain_password",
        cases: 64,
        replayed: true,
        oracle: Some(keychain_password::oracle),
    },
    Target {
        name: "git_ident",
        cases: 64,
        replayed: true,
        oracle: Some(git_ident::oracle),
    },
    Target {
        name: "secret_stream",
        cases: 64,
        replayed: true,
        oracle: Some(secret_stream::oracle),
    },
    Target {
        name: "picker_settings",
        cases: 64,
        replayed: true,
        oracle: None,
    },
    Target {
        name: "openssh_key",
        cases: 64,
        replayed: true,
        oracle: Some(openssh_key::oracle),
    },
    Target {
        name: "der",
        cases: 64,
        replayed: true,
        oracle: Some(der::oracle),
    },
    Target {
        name: "key_format",
        cases: 64,
        replayed: true,
        oracle: Some(key_format::oracle),
    },
    Target {
        name: "bech32",
        cases: 64,
        replayed: true,
        oracle: Some(bech32::oracle),
    },
    Target {
        name: "declaration_file",
        cases: 64,
        replayed: true,
        oracle: Some(declaration_file::oracle),
    },
    Target {
        name: "composed_template",
        cases: 64,
        replayed: true,
        oracle: Some(composed_template::oracle),
    },
    Target {
        name: "dotenv_import",
        cases: 64,
        replayed: true,
        oracle: Some(dotenv_import::oracle),
    },
    Target {
        name: "provider_frame",
        cases: 64,
        replayed: true,
        oracle: Some(provider_frame::oracle),
    },
    Target {
        name: "provider_request",
        cases: 64,
        replayed: true,
        oracle: Some(provider_request::oracle),
    },
    Target {
        name: "access_log",
        cases: 64,
        replayed: true,
        oracle: Some(access_log::oracle),
    },
    Target {
        name: "reason_text",
        cases: 64,
        replayed: true,
        oracle: Some(reason_text::oracle),
    },
    Target {
        name: "statement",
        cases: 64,
        replayed: true,
        oracle: Some(statement::oracle),
    },
    Target {
        name: "roster",
        cases: 64,
        replayed: true,
        oracle: Some(roster::oracle),
    },
];

/// Whether these bytes hold the canary anywhere.
#[must_use]
pub fn holds_canary(bytes: &[u8]) -> bool {
    bytes
        .windows(CANARY.len())
        .any(|window| window == CANARY.as_bytes())
}

/// Assert that neither rendering of a refusal carries the canary.
///
/// # Panics
///
/// When either rendering does: that is the finding.
pub fn assert_clean(error: &crate::Error) {
    let shown = error.to_string();
    let debugged = format!("{error:?}");
    assert!(
        !holds_canary(shown.as_bytes()) && !holds_canary(debugged.as_bytes()),
        "a refusal carries a value"
    );
}

/// The bytes of a value, for an oracle to compare.
pub(crate) fn exposed(secret: &crate::Secret) -> Vec<u8> {
    let mut bytes = Vec::new();
    let written = secret.write_to(&mut bytes);
    assert!(written.is_ok(), "writing a value into memory cannot fail");
    bytes
}

/// The property-test configuration every target uses.
///
/// The case count is the row's unless `PROPTEST_CASES` is set, and the seed is
/// derived from the target's name unless `PROPTEST_RNG_SEED` is set, so a
/// check is a function of the tree and a deeper run is one environment
/// variable away. Failure persistence is off: a finding is promoted as a raw
/// input under `fuzz/regressions/<target>/`, which the check's source keeps.
#[cfg(test)]
pub(crate) fn config(name: &str) -> proptest::test_runner::Config {
    use proptest::test_runner::{Config, RngSeed};

    let default = Config::default();
    let cases = if std::env::var_os("PROPTEST_CASES").is_some() {
        default.cases
    } else {
        INVENTORY
            .iter()
            .find(|row| row.name == name)
            .map_or(default.cases, |row| row.cases)
    };
    let rng_seed = match default.rng_seed {
        RngSeed::Random => {
            let digest = crate::digest::sha256(name.as_bytes());
            let seed = digest.first_chunk::<8>().copied().unwrap_or_default();
            RngSeed::Fixed(u64::from_be_bytes(seed))
        }
        fixed @ RngSeed::Fixed(_) => fixed,
    };
    Config {
        cases,
        rng_seed,
        failure_persistence: None,
        ..default
    }
}

/// The success of a step an oracle requires to succeed.
///
/// # Panics
///
/// When the step failed: that is the finding.
pub(crate) fn required<T, E>(result: Result<T, E>, step: &str) -> Option<T> {
    assert!(result.is_ok(), "{step} failed");
    result.ok()
}

/// Inputs of up to one kibibyte, which is the cap every property draws at.
#[cfg(test)]
pub(crate) fn bytes() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..1024)
}

/// [`config`] for a property that spawns a process per case: thirty-two cases
/// unless `PROPTEST_CASES` is set.
#[cfg(test)]
pub(crate) fn spawning(name: &str) -> proptest::test_runner::Config {
    let mut config = config(name);
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 32;
    }
    config
}
