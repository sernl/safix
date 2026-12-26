# Tasks

## 1. The target

- [x] 1.1 Register `cloudflare` with its Nix options, reserved word, schemas and refused modes.
- [x] 1.2 List every page of names and create an absent one through curl and Cloudflare's API, refusing every other outcome.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test cloudflare` against the stub.
- [x] 2.2 Verify `cargo test -j 3 -p safix-core --locked --lib secret_store`, with the configuration held to a real curl.
- [x] 2.3 Recorded, not observed: `checks.safix-cloudflare` and `checks.safix-rs-test` were not built with this change.

## 3. Documentation

- [x] 3.1 Write the guide, with the section on a Worker's own secrets, the CLI reference, the refusal rows, the environment entries and the threat-model sentence.
- [x] 3.2 Verify `openspec validate create-absent-cloudflare-secrets-store-secrets --strict`.
