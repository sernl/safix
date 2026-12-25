# Tasks

## 1. The target

- [x] 1.1 Measure gopass 1.17.4 and passage 1.7.4a2: the exit status and words for an absent store, an absent entry and one that does not decrypt; what each does to a value's line ends.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against `crates/safix/tests/support/pass-tree-stub.rs`.
  Verify `cargo test -j 3 -p safix --locked --test pass_tree`.
- [x] 2.2 Drive both real tools over stores and keys the test makes, as `checks.safix-pass-tree-cli`.
  Verify `cargo test -j 3 -p safix --locked --test pass_tree_cli` with gopass, passage and gnupg on the path.

## 3. Documentation

- [x] 3.1 Write `docs/guides/gopass-and-passage.md`, the command reference section, the environment rows and the index link.
- [x] 3.2 Verify `openspec validate sync-gopass-and-passage --strict`.
