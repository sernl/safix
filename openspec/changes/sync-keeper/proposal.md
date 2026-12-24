# Proposal

## Why

Operators who keep credentials in Keeper copy them into safix by hand.
Keeper Commander, `keeper`, prints a record as JSON.
It writes a password as `password=<value>` in an argument vector, from a file of commands, or on the standard input its own login prompts read, so the only safe relationship is Keeper into safix.

## What Changes

- A `keeper` sync target: `flake.safix.keeper.mappings.<name>` names a safix entry and a record by its UID, with the one mode `keeper-to-safix`.
- `safix-to-keeper`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before `keeper` is run.
- Each record is read with `keeper --skip-scan get --format json --legacy -- <uid>`, standard input closed.
  The first read is the login check, before any side is read: a login that would have to ask is refused with `safix::manager_signed_out`, whether Commander says so with its exit status or exits zero having printed nothing.
- Commander runs from `/`, because it runs a file in its working directory named like its command as a script of vault commands, and a repository could hold one.
- An object that is not the record with the mapping's UID is refused with `safix::manager_item_ambiguous`, because Commander looks for an unknown UID in titles.
- The mask Commander prints for a password the account may not view is refused rather than pulled.
- `keeper` is reserved as a mapping name and accepted as a target word by both report schemas.

## Impact

- `crates/safix-core/src/keeper.rs`, `manager.rs`, `target_report.rs`, `bridge.rs`, `lib.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/keeper.nix`, `store-targets.nix`, `reserved.nix`, `fields.nix`, `modules/flake/checks/pass.nix`, `integration.nix`, `modules/flake/rust.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/keeper_cli.rs`, `support/keeper-stub.rs`, `harness/mod.rs`.
- `docs/guides/keeper.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- The pinned nixpkgs has no Keeper Commander, so the operator installs it from elsewhere and no check runs it.
  The interface was read in version 18.2.1's source; its signed-out answer and its JSON were seen on that version by hand, and no Keeper account was observed.
