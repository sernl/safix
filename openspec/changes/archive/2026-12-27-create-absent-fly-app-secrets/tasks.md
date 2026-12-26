# Tasks

## 1. The target

- [x] 1.1 Register `fly` with its Nix options, reserved word, schemas and refused modes.
- [x] 1.2 List names and create an absent one through curl and the Machines API, refusing every other outcome.
- [x] 1.3 Report a withheld value as unjudgeable in an audit.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test fly` against the stub.
- [x] 2.2 Verify `cargo test -j 3 -p safix-core --locked --lib secret_store`, with the configuration held to a real curl.
- [x] 2.3 Recorded, not observed: `checks.safix-fly` and `checks.safix-rs-test` were not built with this change.

## 3. Documentation

- [x] 3.1 Write the guide, the CLI reference, the refusal rows, the environment entries and the threat-model sentence.
- [x] 3.2 Verify `openspec validate create-absent-fly-app-secrets --strict`.
