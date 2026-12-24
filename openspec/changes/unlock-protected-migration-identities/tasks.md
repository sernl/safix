# Tasks

## 1. Protected and plugin identities

- [x] 1.1 Unlock a passphrase-protected identity file with `age` on the controlling terminal, once per run even when the plan names it as both source and target, and stage it in memory-backed staging only.
- [x] 1.2 Refuse a protected identity with no controlling terminal before any source is read.
- [x] 1.3 Read a plugin identity through `age` as it is, with the plugin on `PATH`.
  Recorded, not observed: the YubiKey and FIDO2 plugins; the path is exercised through `crates/safix/tests/support/age-plugin-stub.rs`, which the real `age` and `sops` 3.13.3 both decrypt through.

## 2. Verification

- [x] 2.1 Verify `cargo test -j 2 -p safix --locked --test migrate_plan -- a_passphrase_protected a_plugin_source_identity`.
- [x] 2.2 Verify `openspec validate unlock-protected-migration-identities --strict`.
