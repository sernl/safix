# Tasks

## 1. The target

- [x] 1.1 Write the adapter: `pass-cli info` before any side is read, a pull of one active item, an absent item created from a template on standard input, and a change to an existing item refused.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- protonpass`.
  Done: 2 passed; 0 failed.
- [x] 1.2 Drive the modes, the refusals, the channels and that no item is changed or deleted through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test protonpass_cli`.
  Done: 5 passed; 0 failed.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.protonpass.mappings`, reserve the word, and refuse `two-way`, `notes` and `tags` at evaluation.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/proton-pass.md`, the CLI reference section, the refusal rows and the environment variables, with what was not observed.
- [x] 3.2 Verify `openspec validate sync-protonpass --strict`.
  Done: valid.
