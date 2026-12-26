# Tasks

## 1. The target

- [x] 1.1 Read the source of `bws` 2.1.0 and run the vendor's build against a local server for the listing, the token refusals and a project that is not there.
- [x] 1.2 Write the adapter: the token checked before any side is read, each project listed once, a shared key refused, and every write refused.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- bws`.
  Done: 3 passed; 0 failed.
- [x] 1.3 Drive the pull, the shared key, the three token refusals, the project that is not there and the refused modes through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test bws_cli`.
  Done: 5 passed; 0 failed.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.bws.mappings`, reserve the word, and refuse every mode but `bws-to-safix`, a project that is not a UUID and an empty key at evaluation.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/bitwarden-secrets-manager.md`, the CLI reference section, the refusal rows and the environment variables, with what was not observed.
- [x] 3.2 Verify `openspec validate sync-bws --strict`.
  Done: valid.
