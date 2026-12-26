# Tasks

## 1. The target

- [x] 1.1 Register `infisical` with its Nix options, reserved word and schemas.
- [x] 1.2 Read stored text and write through a link to standard input, with a second read before a write and a third after.
- [x] 1.3 Refuse a missing token, a service token, a hidden value and white space the server would trim.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test infisical` against the stub.
  Done: 16 passed.

## 3. Documentation

- [x] 3.1 Write the guide section, the CLI reference, the environment entry and the threat-model sentences.
- [x] 3.2 Verify `openspec validate sync-infisical --strict`.
  Done: valid.
