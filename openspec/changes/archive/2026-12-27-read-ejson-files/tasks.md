# Tasks

## 1. The target

- [x] 1.1 Measure ejson 1.6.0: what `decrypt` prints, and its refusals without a private key and over a value still in the clear.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.

## 2. Tests and checks

- [x] 2.1 Drive the mode, the refused modes and the refusals against `crates/safix/tests/support/ejson-stub.rs`.
  Verify `cargo test -j 3 -p safix --locked --test ejson`.
- [x] 2.2 Pull from a file the real `ejson` encrypted, as `checks.safix-ejson-cli`.
  Verify `cargo test -j 3 -p safix --locked --test ejson_cli` with ejson on the path.

## 3. Documentation

- [x] 3.1 Write `docs/guides/ejson.md`, the command reference section, the environment row and the index link.
- [x] 3.2 Verify `openspec validate read-ejson-files --strict`.
