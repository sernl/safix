# Proposal

## Why

A project moving off EJSON, or one whose EJSON file another team owns, needs its values in safix and needs to be told when they change.

## What Changes

- An `ejson` store target, declared under `flake.safix.ejson`, with one mode, `ejson-to-safix`.
- `safix-to-ejson`, `two-way` and `backup` are refused at evaluation and before `ejson` runs, because ejson's documented way to add a value puts it in the file in the clear first.
- `ejson` becomes a reserved mapping word.

## Impact

- `crates/safix-core/src/ejson.rs` and `modules/flake/safix/ejson.nix`, new.
- `crates/safix/tests/ejson.rs`, `ejson_cli.rs` and `tests/support/ejson-stub.rs`, new; `checks.safix-ejson` and `checks.safix-ejson-cli`.
- `docs/guides/ejson.md`, new.
