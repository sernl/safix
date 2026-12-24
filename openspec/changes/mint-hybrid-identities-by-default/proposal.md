# Proposal

## Why

age 1.4 mints hybrid X25519 + ML-KEM-768 identities by default, and its documentation names refusing to encrypt to classic recipients as a future default.
safix 0.6.1 minted classic X25519 identities unless asked for `--hybrid`, so every person it onboarded holds an identity a recorded-now, decrypted-later adversary with a quantum computer could open.

## What Changes

- **BREAKING** `safix keygen <user>`, `safix keygen --kind age` and `safix init` mint a hybrid identity by default; `--classic` mints a classic X25519 one, and `--hybrid` stays accepted as the default's name.
- **BREAKING** The home-manager option `safix.identity.generateKey` mints the kind the new option `safix.identity.generateKeyKind` names, `hybrid` by default.
- **BREAKING** `safix_core::keygen::run` takes the kind; `safix_core::init::Request` has `classic` in place of `hybrid`.
- Existing identities are untouched.
- The custody concept states what stays classic (a machine's recipient from its SSH host key, SSH recipients, hardware keys), that a native-age file cannot mix the kinds, and what `AGE_PQC_REQUIRED` then refuses.
- The integration harness mints hybrid fixture identities under the test-only `SAFIX_TEST_IDENTITY_KIND=hybrid`, and two flake checks rerun the built suite that way against age 1.3.2 and age 1.4.0.

## Impact

- `crates/safix-core/src/keygen.rs`, `init.rs`, `identity.rs`; `crates/safix/src/main.rs`, `onboarding.rs`, `grammar.rs`, `usage.rs`.
- `modules/consume/home.nix`; `modules/flake/checks/integration.nix`, `installer.nix`, `gate-guard.nix`, `modules/flake/rust.nix`.
- `docs/concepts/custody.md`, `docs/reference/cli/people-and-identities.md`, `docs/reference/environment.md`.
- `crates/safix/tests/keygen.rs`, `onboarding.rs`, `harness/mod.rs`.
