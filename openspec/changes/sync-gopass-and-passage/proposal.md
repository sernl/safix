# Proposal

## Why

safix syncs with `pass`, and people who moved on to its descendants, gopass and passage, could not use that target: gopass mounts several stores and passage encrypts with age.

## What Changes

- Two store targets, `gopass` under `flake.safix.gopass` and `passage` under `flake.safix.passage`, each with the four modes and all four fields, in the layout the `pass` target writes.
- Both are one adapter over each tool's own `show` and `insert`; a value and its fields cross on standard input and standard output.
- Refused: a store that is not there, an entry that does not decrypt, a gopass attachment, a carriage return into gopass, and a write the store does not give back.
- `gopass` and `passage` become reserved mapping words.

## Impact

- `crates/safix-core/src/pass_tree.rs`, new; `pass.rs` shares its layout and its walk of a store; `target_report.rs` gains the one place a target's command is run.
- `modules/flake/safix/gopass.nix` and `passage.nix`, new.
- `crates/safix/tests/pass_tree.rs`, `pass_tree_cli.rs` and `tests/support/pass-tree-stub.rs`, new; `checks.safix-pass-tree` and, on Linux, `checks.safix-pass-tree-cli`.
- `docs/guides/gopass-and-passage.md`, new.
