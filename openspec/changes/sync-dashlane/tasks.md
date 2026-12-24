# Tasks

## 1. The target

- [x] 1.1 Write the adapter: `dcli status` and `dcli sync` before any side is read, a pull of the one credential with the exact title, and every write refused.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- dashlane`.
  Done: 2 passed; 0 failed.
- [x] 1.2 Drive the pull, the ambiguous title, the signed-out and locked vaults and the refused modes through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test dashlane_cli`.
  Done: 4 passed; 0 failed.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.dashlane.mappings`, reserve the word, and refuse every mode but `dashlane-to-safix` and the `tags` field at evaluation.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/dashlane.md`, the CLI reference section, the refusal rows and the environment variables, with what was not observed.
- [x] 3.2 Verify `openspec validate sync-dashlane --strict`.
  Done: valid.
