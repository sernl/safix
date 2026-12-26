# Tasks

## 1. The target

- [x] 1.1 Extend the dotenv reader to locate one assignment and write one back that reads as the same value, held by property tests.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against the real `age`.
  Verify `cargo test -j 3 -p safix --locked --test age_dotenv` and `cargo test -j 3 -p safix-core --locked --lib dotenv`.

## 3. Documentation

- [x] 3.1 Write `docs/guides/age-dotenv.md`, the command reference section and the index link.
- [x] 3.2 Verify `openspec validate sync-age-dotenv-files --strict`.
