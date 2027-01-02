#![forbid(unsafe_code)]

//! The safix runtime as a library.
//!
//! safix is two halves. The nix half — declarations, resolution, audiences and
//! the recipient policy — is an algebra with a consumer-facing option surface,
//! and it stays in nix. This crate is the other half: the runtime that talks to
//! `sops`, to `git`, and to the operator, and it is the half that touches
//! plaintext.
//!
//! Nothing here requires a terminal. Argument parsing, prompting and the
//! rendering of refusals belong to the `safix` command; a refusal from this
//! crate is a value of [`Error`] carrying the data its message needs, so an
//! embedder can act on it without parsing prose.
//!
//! # The shape of a run
//!
//! [`Workspace`] is one run's view of one repository: it finds the repository,
//! evaluates the attributes of `flake.safix.lib` the runtime reads, and
//! resolves a name to the file and key holding it. [`check`] is the drift
//! report over that view, and [`audit`] the one over the clan bridge — two
//! reports rather than one because the second needs the decryption and the clan
//! the first is defined by refusing. [`sops`] and [`git`] are the two subprocess
//! drivers, and [`Secret`] is what a decrypted value comes back as.
//!
//! # What is here
//!
//! One module per subcommand that does more than read: [`set`] writes one typed
//! value, [`fix`] converges the policy and the ciphertext onto the
//! declarations, [`generate`] walks the generator graph, [`keygen`] mints an
//! identity, [`adduser`] declares a person, [`enroll`] takes a hardware key
//! from a blank card to a proven recovery identity, and [`group`] edits one
//! group's membership. [`declaration`] is the text editor the last two write
//! declarations through — line insertions parsed by the real parser before
//! anything is staged, rather than an evaluation that would lose every comment in
//! the record it rewrote. [`inputs`] is how a
//! generator's values reach its script, [`sandbox`] is the envelope that script
//! runs inside, and [`scratch`] is what an aborted write must not leave behind.
//! [`definition`] is the record a mint leaves of the declaration it minted
//! under, which is what lets [`check`] report a value whose generator has
//! changed since, and [`stamps`] is the record beside it of when a value was
//! first written and when it last changed. [`age_header`] is what a raw age
//! file's header discloses without decryption, which is what lets [`check`]
//! compare its SSH recipients by tag. [`delegation`] is who may perform
//! a scaffold for whom, read
//! off the declarations and matched against the identity the resulting commit
//! would carry; it guards the cooperative path and is explicitly not
//! authorization, which its own documentation states at length.
//!
//! [`enroll`] is the one exception to the sentence above about terminals, and
//! only in appearance. It refuses without one, because a card has to be touched
//! and somebody has to be told when; but it opens no terminal of its own to read
//! from — the pseudo-terminal it opens exists so that a subprocess which reads
//! only from a terminal can be answered, and the two questions the operator
//! answers still arrive through traits the command implements.
//!
//! Every one of them was compared against a shell runtime by the differential
//! harness before it shipped — standard output, standard error, exit code and
//! effect on the repository, over one fixture fleet. Both that runtime and that
//! harness were retired once the port completed and the claims they carried were
//! written as assertions against literals; see
//! `openspec/changes/archive/2026-08-17-rewrite-runtime-in-rust/` for the port
//! and `openspec/changes/archive/2026-08-17-rust-only-runtime/` for the
//! retirement.

pub mod access;
pub mod add;
pub mod adduser;
mod age_audience;
pub mod age_dotenv;
pub mod age_header;
mod agreement;
pub mod audit;
mod base64;
mod bech32;
pub mod bitwarden;
pub mod bridge;
pub mod bws;
pub mod check;
pub mod ciphertext;
pub mod clan;
pub mod converge;
pub mod dashlane;
pub mod declaration;
pub mod declaration_file;
pub mod declared;
pub mod definition;
pub mod delegation;
pub mod deliver;
mod der;
pub mod digest;
pub mod edit;
pub mod ejson;
pub mod endpoint;
pub mod enroll;
mod error;
pub mod exposure;
pub mod fix;
mod foreign;
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod fuzzing;
pub mod generate;
pub mod git;
pub mod group;
pub mod host;
pub mod identity;
pub mod import;
pub mod init;
pub mod inputs;
pub mod install;
pub mod keeper;
#[cfg(test)]
mod key_fixtures;
pub mod key_format;
pub mod keygen;
pub mod kubernetes;
pub mod lastpass;
mod lock_bump;
pub mod macos_keychain;
mod manager;
pub mod merge;
pub mod migrate;
pub mod model;
pub mod nix;
pub mod notify;
pub mod offer;
pub mod onepassword;
mod openssh_key;
pub mod pass;
pub mod pass_tree;
pub mod passbolt;
pub mod passphrase;
mod pending;
mod probe;
pub mod progress;
pub mod protonpass;
pub mod provider;
pub mod prune;
pub mod public;
mod random;
pub mod recipient;
mod records;
pub mod recovery;
mod relocation;
pub mod removeuser;
pub mod rotate;
pub mod sandbox;
pub mod scratch;
mod secret;
pub mod secret_service;
pub mod secret_store;
pub mod service_rotation;
pub mod set;
pub mod setec;
pub mod signing;
pub mod sops;
pub mod sops_file;
mod stage;
pub mod staging;
pub mod stamps;
pub mod store;
mod store_process;
pub mod sync;
pub mod target_report;
pub mod terminal;
mod typed;
pub mod upload;
mod workspace;

pub use error::{Code, Error, Result};
pub use progress::Progress;
pub use secret::Secret;
pub use workspace::{DeclarationSource, Workspace, default_user_among, login_name};
