# Proposal

## Why

On a Linux desktop the credentials a browser, a mail client or a script reads live in the freedesktop.org Secret Service: GNOME Keyring, KeePassXC's Secret Service integration or oo7.
safix could not keep an entry and a keyring item from drifting apart, so a value rotated in safix stayed stale in the keyring, or the reverse.

## What Changes

- A `secret-service` store target, declared under `flake.safix.secretService.mappings`, with the four modes `safix-to-secret-service`, `secret-service-to-safix`, `two-way` and `backup`, converged by `safix sync secret-service` and compared by `safix audit secret-service`.
- A mapping names its item by an attribute set; an address is the attributes written `name=value`, sorted and space-separated.
- The value crosses to libsecret's `secret-tool store` on standard input and back from `secret-tool lookup` on standard output, never in an argument vector or the environment.
- No field is carried, because every attribute of an item is readable without unlocking; a declared field is refused at evaluation and at run time.
- Refused with their own codes: a locked collection, naming `secret-tool search --unlock ...`; attributes matching more than one item; a write over an item carrying more attributes than declared, which `secret-tool store` would answer by adding a second item; no Secret Service on the session bus, bounded at 10 seconds in case `secret-tool` does not exit there; an absent or empty item under a pulling mapping.
- A two-way mapping remembers its last agreement in a companion item whose only attribute is `safix-sync-state`, valued the address, holding the agreement record and never the value; a declaration naming that attribute is refused at evaluation.
- Nothing is deleted and nothing is unlocked: `secret-tool clear` and `lock` are never run.
- `secret-service` becomes a reserved mapping word.

## Impact

- `crates/safix-core/src/secret_service.rs`, new; `target_report.rs`, `bridge.rs`, `lib.rs`, `error/`.
- `modules/flake/safix/secret-service.nix`, new; `store-targets.nix`, `fields.nix`, `reserved.nix`.
- `schema/sync.schema.json`, `schema/audit.schema.json`.
- `crates/safix/tests/secret_service.rs` and `secret_service_cli.rs`, new; `tests/support/secret-tool-stub.rs`, new; `tests/harness/mod.rs`; `crates/safix/Cargo.toml`.
- `modules/flake/checks/cli.nix`: `checks.safix-secret-service` and, on Linux, `checks.safix-secret-service-cli` against libsecret 0.21.7, gnome-keyring 50.0 and dbus.
- `docs/guides/secret-service.md`, new; `docs/reference/refusals.md`, `docs/reference/cli/password-managers.md`, `docs/index.md`.
