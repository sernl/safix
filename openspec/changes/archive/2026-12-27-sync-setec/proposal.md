# Proposal

## Why

A tailnet's services read their secrets from setec, and safix could not keep an entry and a setec secret from drifting apart.

## What Changes

- A `setec` store target, declared under `flake.safix.setec`, with the four modes: one secret's active version, through the `setec` command.
- A write saves a version with `put --verbatim` from standard input, activates it and reads it back; no version is deleted.
- Refused: a server that does not give the secret, an empty value, a server URL that is not `https://`.
- `setec` becomes a reserved mapping word.
- The behaviour comes from the command's source; no part of it was run against a server.

## Impact

- `crates/safix-core/src/setec.rs` and `modules/flake/safix/setec.nix`, new.
- `crates/safix/tests/setec.rs` and `tests/support/setec-stub.rs`, new; `checks.safix-setec`.
- `docs/guides/setec.md`, new.
