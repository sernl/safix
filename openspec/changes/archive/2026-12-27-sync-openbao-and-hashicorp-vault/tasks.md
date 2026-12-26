# Tasks

## 1. The targets

- [x] 1.1 Register `openbao` and `hashicorp-vault` as store targets with their Nix options, reserved words and schemas.
- [x] 1.2 Read and write KV version 2 secrets through the client, with the value on standard input and `-cas` on every write.
- [x] 1.3 Refuse a sealed server, an ambiguous address and a key holding `#`.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test openbao` against the stub.
  Done: 11 passed.
- [x] 2.2 Verify `cargo test -j 3 -p safix --locked --test openbao_cli` against `bao server -dev` 2.7.2, and build `checks.safix-openbao-cli`.
  The cargo run passed, 7 tests, including the sealed server and a carriage return stored exactly; `checks.safix-openbao-cli` built, 7 passed.
- [x] 2.3 Read every write back by the version it made.
  Verify `cargo test -j 8 -p safix --locked --test openbao --test openbao_cli`.
  Done: 12 and 7 passed, including a server that keeps another value than the one sent, on both targets.
  Recorded, not observed: `checks.safix-openbao-cli` was not built again after this task.

## 3. Documentation

- [x] 3.1 Write the guide, the CLI reference section, the refusal rows, the environment entries and the threat-model sentences.
- [x] 3.2 Verify `openspec validate sync-openbao-and-hashicorp-vault --strict`.
  Done: valid.
