# Proposal

## Why

Operators who keep credentials in Dashlane copy them into safix by hand.
The Dashlane CLI, `dcli`, reads credentials as JSON and has no command that creates or changes one, so the only safe relationship is Dashlane into safix.

## What Changes

- A `dashlane` sync target: `flake.safix.dashlane.mappings.<name>` names a safix entry and a credential by its exact title, with the one mode `dashlane-to-safix`.
- `safix-to-dashlane`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before `dcli` is run.
- Before any side is read, `dcli status` must say `Logged in: Yes` and `Locked: No`, otherwise `safix::manager_signed_out` names `dcli sync` or `dcli configure save-master-password true`, and `dcli sync` must succeed, otherwise `safix::manager_refresh_failed`.
- Credentials are read with `dcli password --output json title=<title>`, standard input at its end, and only exact title matches count; two of them are refused with `safix::manager_item_ambiguous`.
- No lingering credentials are listed: a credential lives in no folder a mapping names.
- `dashlane` is reserved as a mapping name and accepted as a target word by both report schemas.

## Impact

- `crates/safix-core/src/dashlane.rs`, `target_report.rs`, `bridge.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/dashlane.nix`, `store-targets.nix`, `reserved.nix`, `modules/flake/checks/pass.nix`, `integration.nix`, `modules/flake/rust.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/dashlane_cli.rs`, `support/dcli-stub.rs`, `harness/mod.rs`.
- `docs/guides/dashlane.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- Nothing was observed against the real `dcli`: it needs a Dashlane account, and nixpkgs does not package it.
