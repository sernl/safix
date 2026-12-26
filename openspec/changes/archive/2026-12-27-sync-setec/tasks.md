# Tasks

## 1. The target

- [x] 1.1 Establish the command's channels from its source at commit bc168fdb2362: `put` reads standard input, `get` writes the bare value where its output is not a terminal, and a later version waits for `activate`.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against `crates/safix/tests/support/setec-stub.rs`, written from the same source.
  Verify `cargo test -j 3 -p safix --locked --test setec`.

## 3. Documentation

- [x] 3.1 Write `docs/guides/setec.md`, which opens by saying the target was not run against a server, the command reference section, the environment row and the index link.
- [x] 3.2 Verify `openspec validate sync-setec --strict`.
