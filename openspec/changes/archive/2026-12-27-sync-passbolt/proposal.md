# Proposal

## Why

Operators who share credentials through a Passbolt server copy them into safix by hand.
The client nixpkgs packages, `go-passbolt-cli`, prints a resource as JSON, and writes a password only as `--password <value>`, an argument vector.
So the only safe relationship is Passbolt into safix.

## What Changes

- A `passbolt` sync target: `flake.safix.passbolt.mappings.<name>` names a safix entry and a resource by its UUID, with the one mode `passbolt-to-safix`.
- `safix-to-passbolt`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before `passbolt` is run.
- Each resource is read with `passbolt get resource --id <id> --json`, standard input closed, so a passphrase or a second factor the client would ask for fails instead of waiting.
- The client has no session and logs in on every call, so the first read is the login check, before any side is read: a login that fails is refused with `safix::manager_signed_out`, naming the client's configuration file.
- An address is a UUID and is refused at evaluation otherwise; resource names are not unique and are not accepted.
- `passbolt` is reserved as a mapping name and accepted as a target word by both report schemas.
- A check, `safix-passbolt-client`, pulls through the packaged client from a server the test answers for.

## Impact

- `crates/safix-core/src/passbolt.rs`, `target_report.rs`, `bridge.rs`, `lib.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/passbolt.nix`, `store-targets.nix`, `reserved.nix`, `fields.nix`, `modules/flake/checks/passbolt.nix`, `pass.nix`, `integration.nix`, `modules/flake/rust.nix`, `flake.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/passbolt_cli.rs`, `passbolt_client.rs`, `support/passbolt-stub.rs`, `harness/mod.rs`.
- `docs/guides/passbolt.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- No Passbolt server was observed.
