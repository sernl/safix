# Proposal

## Why

clan's vars and agenix-rekey's intermediary secrets let a value exist only so other generators can derive from it, such as a salt or a seed, without any host or process receiving it.
In safix every entry was installed and delivered wherever its audience reached.

## What Changes

- An entry may be declared `intermediary`, in nix and in `safix.toml`.
- No machine or user profile installs an intermediary, `safix run --all` and `safix env --all` leave it out, and the secretspec provider does not serve it.
- Naming one with `--only` or in a scope is refused with `safix::intermediary_not_delivered`.
- A grant that puts a machine in an intermediary's audience is refused at evaluation, because the machine's host key could still decrypt it.
- Generators and `composed` values read it, and `safix get` reads it.

## Impact

- `modules/flake/safix/types.nix`, `resolve.nix`, `declaration-file.nix`, the editor schema; `crates/safix-core/src/model.rs`, `deliver/mod.rs`, `provider/*`, `error/*`.
- `docs/reference/declarations.md`, `docs/reference/declaration-file.md`, `docs/reference/refusals.md`, `docs/guides/generators.md`.
- `crates/safix/tests/derived_values.rs`, `modules/flake/checks/generators.nix`.
- Public interface: `Placement` gains `intermediary`, `Deliverable::intermediary()` and `Error::IntermediaryNotDelivered` are new.
