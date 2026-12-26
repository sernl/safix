# Tasks

## 1. The target

- [x] 1.1 Measure sops 3.13.3: `sops set --value-stdin` keeps every other leaf's ciphertext, comments and order, and leaves a key the rules exclude in the clear.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.
- [x] 1.3 Read every write back, and give the targets that follow one set of refusals.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against the real `sops` and age.
  Verify `cargo test -j 3 -p safix --locked --test sops_file`.
- [x] 2.2 Hold the refusals evaluation makes in `checks.safix-store-targets`.

## 3. Documentation

- [x] 3.1 Write `docs/guides/sops-files.md`, the refusal rows, the command reference section and the index link.
- [x] 3.2 Verify `openspec validate sync-foreign-sops-files --strict`.
