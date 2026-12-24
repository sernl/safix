# Tasks

## 1. The target

- [x] 1.1 Read `edit.c`, `cmd-edit.c`, `cmd-show.c`, `cmd-ls.c`, `cmd-sync.c`, `blob.c`, `agent.c` and `cmd.c` of `lastpass-cli` 1.6.2 for how a value, a session, a match and a refresh behave, and record each in `crates/safix-core/src/lastpass.rs`.
- [x] 1.2 Write the adapter: the session check and the refresh before any side is read, one `edit` per field on standard input, writes to a present account by its id, a NUL byte refused, and the agreement in a companion account.
  Verify `cargo test -j 3 -p safix-core --locked --lib -- lastpass`.
  Done: 3 passed; 0 failed.
- [x] 1.3 Hold the stand-in to the real client: `crates/safix/tests/lastpass_mock.rs` drives `lpass-test`, the client built with its own mock server, and runs one two-way `safix sync lastpass` through it.
  Verify `cargo test -j 3 -p safix --locked --test lastpass_mock` with `SAFIX_TEST_LPASS_MOCK` set.
  Done: 7 passed; 0 failed.
- [x] 1.4 Settle where the agreement lives: the account's modification time is tried against the real client, and the guide states whom the digest helps.
  Done: a changed account keeps no modification time across a local save, so the digest stays in the companion.
- [x] 1.5 Drive every mode, the refusals, the channels and that nothing is deleted through safix against the stand-in.
  Verify `cargo test -j 3 -p safix --locked --test lastpass_cli`.
  Done: 8 passed; 0 failed.
- [x] 1.6 Refuse a url that names no scheme, which `lpass` stores with `http://` in front, before any field is written.
  Done: the first run against the real client found the change; `lastpass_mock` and `lastpass_cli` hold it.

## 2. The declaration

- [x] 2.1 Declare `flake.safix.lastpass.mappings`, reserve the word, and refuse at evaluation a folder, an all-digit name, the companion's suffix and `tags`.
  Verify the checks `safix-store-targets`, `safix-pass` and `safix-reserved-words`.
  Done: each built.

## 3. Documentation and checks

- [x] 3.1 Write `docs/guides/lastpass.md`, the CLI reference section, the refusal rows and the environment variables, with what was not observed.
- [x] 3.2 Build the checks `safix-lastpass` and `safix-lastpass-mock`.
  Done: built.
- [x] 3.3 Verify `openspec validate sync-lastpass --strict`.
  Done: valid.
