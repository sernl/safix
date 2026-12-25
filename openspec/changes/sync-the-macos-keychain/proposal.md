# Proposal

## Why

On a Mac the credentials programs read live in the login keychain, and safix could keep an entry in step with a keyring only on Linux.

## What Changes

- A `macos-keychain` store target, declared under `flake.safix.macosKeychain`, with the four modes: one generic password item of one keychain file, through `/usr/bin/security`.
- A write is one command on the standard input of `security -i`, the value in hexadecimal; `-w <password>` is never used.
- Refused: a keychain that is not there or is locked, an item under another label, a value too long for one command.
- `macos-keychain` becomes a reserved mapping word.
- The behaviour comes from Apple's manual and source; no part of it was run on a Mac.

## Impact

- `crates/safix-core/src/macos_keychain.rs` and `modules/flake/safix/macos-keychain.nix`, new.
- `crates/safix-core/src/fuzzing/keychain_password.rs`, `fuzz/fuzz_targets/keychain_password.rs` and its inputs, new.
- `crates/safix/tests/macos_keychain.rs` and `tests/support/security-stub.rs`, new; `checks.safix-macos-keychain`.
- `docs/guides/macos-keychain.md`, new.
