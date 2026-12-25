# Tasks

## 1. The target

- [x] 1.1 Register `doppler` with its Nix options, reserved word and schemas.
- [x] 1.2 Read raw values and write on standard input, with a second read before a write and a third after.
- [x] 1.3 Refuse what the client's line reading would change, a restricted secret, and a token of another config.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test doppler` against the stub.
  Done: 13 passed.

## 3. Documentation

- [x] 3.1 Write the guide section, the CLI reference, the refusal row, the environment entry and the threat-model sentences.
- [x] 3.2 Verify `openspec validate sync-doppler --strict`.
  Done: valid.
