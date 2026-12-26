# Proposal

## Why

An age identity file encrypted with `age -p` keeps the identity unreadable to anyone who copies the file.
safix 0.6.2 handed such a file to sops, which asks once per document, through gpg-agent where one answers and otherwise at the terminal, and to age, which asks at the terminal once per file it decrypts.

## What Changes

- A passphrase-encrypted identity file works for SOPS and raw age files at a terminal: safix asks for the passphrase on `/dev/tty` without echo, once per run, decrypts the file with the `age-plugin-batchpass` beside `age` over a pipe, and keeps the identities in memory only.
- Without a terminal the run is refused as `safix::identity_passphrase_needs_terminal`; a wrong passphrase as `safix::identity_passphrase_rejected`; an `age` without the plugin as `safix::identity_passphrase_unsupported`.
- `keygen`, `init` and enrolment refuse to append to such a file as `safix::identity_file_encrypted`; `identity backup --kind age` unlocks it.
- New public module `safix_core::passphrase`, with the `PassphrasePrompt` trait the command installs.

## Impact

- `crates/safix-core/src/passphrase.rs` (new), `offer.rs`, `identity.rs`, `error/`; `crates/safix/src/prompt.rs`, `main.rs`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`, `docs/reference/cli/people-and-identities.md`.
- `crates/safix/tests/identity_offer.rs`.
