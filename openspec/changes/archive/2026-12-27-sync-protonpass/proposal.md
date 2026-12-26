# Proposal

## Why

Operators who keep credentials in Proton Pass copy values between it and safix by hand.
`pass-cli` creates an item from a JSON template on standard input, which keeps a value private, but changes an existing item only with `item update --field name=value`, which puts the value in an argument vector.

## What Changes

- A `protonpass` sync target: `flake.safix.protonpass.mappings.<name>` names a safix entry and a login item by `vault` and `title`, with the mode `safix-to-protonpass`, `protonpass-to-safix` or `backup`.
- `two-way` is refused at evaluation and, should it reach a run, with `safix::manager_mode_refused` before `pass-cli` is run, because its recorded agreement would have to be rewritten on an existing item.
- An absent item is created with `item create login --from-template -`, the value, username and url in the template on standard input.
- A write to an item that exists is refused with `safix::manager_change_refused`, naming the Proton Pass app as where to change it; `item update`, `item delete`, `item trash` and `item move` are never run.
- `pass-cli info` must answer for a session before any side is read, otherwise `safix::manager_signed_out` names `pass-cli login`.
- A title several active items share is refused with `safix::manager_item_ambiguous`.
- `PROTON_PASS_AGENT_REASON` is set for each `pass-cli` child to `safix sync protonpass` unless the operator set it.
- `protonpass` is reserved as a mapping name and accepted as a target word by both report schemas.

## Impact

- `crates/safix-core/src/protonpass.rs`, `target_report.rs`, `bridge.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/protonpass.nix`, `store-targets.nix`, `reserved.nix`, `modules/flake/checks/pass.nix`, `integration.nix`, `modules/flake/rust.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/protonpass_cli.rs`, `support/protonpass-stub.rs`, `harness/mod.rs`.
- `docs/guides/proton-pass.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- Nothing past `pass-cli` 2.5.1's `--help` and its signed-out answer was observed against the real tool; no check runs it, because every other command needs a Proton account and the network.
