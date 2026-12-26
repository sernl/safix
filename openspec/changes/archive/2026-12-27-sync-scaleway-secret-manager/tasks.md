# Tasks

## 1. The target

- [x] 1.1 Register the target with its Nix options, reserved word and schemas.
- [x] 1.2 Read, write and read back through the CLI with the value on standard input, a recheck before a change and no deleting operation.
- [x] 1.3 Refuse at evaluation what the service does not admit or would read two ways.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test scaleway_secret_manager` against `safix-scw-stub`.
  Done: 19 passed.
- [x] 2.2 Verify `cargo test -j 3 -p safix-core --locked --lib secret_store`.
  Done: 12 passed.
- [x] 2.3 Verify the evaluation refusals of `checks.safix-cloud-secret-stores`.
  Done: evaluated, and every asserted message equals its expectation; the check itself is not built.
- [x] 2.4 Recorded, not observed: a push, a pull and a two-way mapping against the service itself.
  The service needs an account and the network, and the guide says it is unobserved.

## 3. Documentation

- [x] 3.1 Write the guide section, the CLI reference, the refusal rows and the environment entry.
- [x] 3.2 Verify `openspec validate sync-scaleway-secret-manager --strict`.
  Done: valid.
