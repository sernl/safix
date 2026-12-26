# Tasks

## 1. The target

- [x] 1.1 Establish the private way in from security(1), dated January 17, 2024, and the source of Security-61901.120.67: `-i` reads commands from standard input in a 4096-byte buffer, and `-X` takes hexadecimal.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.
- [x] 1.3 Add the `keychain_password` fuzz target for the reader of what `find-generic-password -g` prints.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against `crates/safix/tests/support/security-stub.rs`, written from the same source.
  Verify `cargo test -j 3 -p safix --locked --test macos_keychain` and `cargo test -j 3 -p safix-core --locked --lib keychain`.

## 3. Documentation

- [x] 3.1 Write `docs/guides/macos-keychain.md`, which opens by saying the target was not run on a Mac, the command reference section, the environment row and the index link.
- [x] 3.2 Verify `openspec validate sync-the-macos-keychain --strict`.
