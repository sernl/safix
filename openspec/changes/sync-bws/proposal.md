# Proposal

## Why

Operators who keep machine secrets in Bitwarden Secrets Manager copy them into safix by hand.
Its client, `bws`, lists a project's secrets as JSON, and writes one only as `secret create <key> <value> <project>` or `secret edit <id> --value <value>`, which puts the value in an argument vector.
So the only safe relationship is Secrets Manager into safix.

## What Changes

- A `bws` sync target: `flake.safix.bws.mappings.<name>` names a safix entry and a secret by `project`, a UUID, and `key`, with the one mode `bws-to-safix`.
- `safix-to-bws`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before `bws` is run.
- `BWS_ACCESS_TOKEN` must be set and accepted by `bws` for the first mapped project before any side is read, otherwise `safix::manager_signed_out`; safix neither reads, prints nor stores it.
- Each project is listed once with `bws secret list <project> --output json`, standard input at its end.
  A key several of its secrets share is refused with `safix::manager_item_ambiguous`, and a secret no mapping declares is reported and left alone.
- `bws` is reserved as a mapping name and accepted as a target word by both report schemas.

## Impact

- `crates/safix-core/src/bws.rs`, `target_report.rs`, `bridge.rs`, `lib.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/bws.nix`, `store-targets.nix`, `reserved.nix`, `modules/flake/checks/pass.nix`, `integration.nix`, `modules/flake/rust.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/bws_cli.rs`, `support/bws-stub.rs`, `harness/mod.rs`.
- `docs/guides/bitwarden-secrets-manager.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- No check runs the real `bws`, because nixpkgs marks it unfree; its answers were read off the vendor's 2.1.0 build by hand against a local server, and Bitwarden's service was not observed.
