# Proposal

## Why

A repository declaring its secrets in nix has an empty delivery contract: every entry is required, has no description and no scope, and takes the variable its name yields.
Scopes, a custom variable, `as_path`, `composed`, `encoding`, `extract`, a description, requiredness and presence groups, and `redact` exist only in `safix.toml`, so a nix-form repository cannot use `safix run --scope`, a composed connection string or masking by declaration without moving its declarations into a file.
The entry-level `redact` this release first added to nix placements was a second, per-holder spelling of a per-entry declaration.

## What Changes

- `flake.safix.delivery.entries.<name>` declares `variable`, `description`, `required` (a boolean or `{ atLeastOne; exactlyOne; }`), `asPath`, `redact`, `composed`, `encoding` and `extract` (`{ format; pointer; from; }`) for an entry of the default profile, keyed by entry name or variable as a declaration file's key is.
- `flake.safix.delivery.scopes.<name>` declares `secrets` and `redact` as `[scopes]` does.
- The nix form's declarations are read and judged by the same readers and rules as `[profiles.default]` and `[scopes]` of a declaration file, so they mean the same and are refused with the same refusals, and are projected into `flake.safix.lib.contract` in the same shape with `project` null.
- A stored entry no user holds a placement of is refused, and so are these options beside `flake.safix.declarationFile`.
- A repository that declares none of it projects exactly the empty contract it projects today.
- `redact` on `flake.safix.users.<u>.private.<name>` and `flake.safix.catalogue.<name>`, added earlier in this release and never published, is removed in favour of `flake.safix.delivery.entries.<name>.redact`.
- A default value, a type and a generator stay declaration-file-only.

## Impact

- `modules/flake/safix/options.nix`, `declaration-file.nix`, `default.nix`, `types.nix`, `resolve.nix`.
- `crates/safix-core/src/model.rs`, `deliver/mod.rs`, `declaration_file/resolve.rs`.
- `modules/flake/checks/declaration-file.nix` and the `delivery` fixture.
- `crates/safix/tests/process_delivery.rs` and the harness.
- `docs/reference/declarations.md`, `docs/reference/json-output.md`, `docs/guides/process-delivery.md`.
