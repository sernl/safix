# Proposal

## Why

`safix run` refuses when a selected entry holds no value, unless the person knows to pass `--set-missing`, and a `safix.toml` has no way to say that an entry is one a person types.
A one-time code, an unlock passphrase or a borrowed credential has no place at all: safix can only deliver what it stores, so such a value ends up in a shell history or an `.env` file.
secretspec declares both, with `prompt = true` and its `null` provider.

## What Changes

- A declaration takes `prompt`: `true` has `run` ask for a missing value, store it and commit it, as `run --set-missing` does; a table chooses the prompt's type and description and has `generate` ask too.
- A declaration takes `stored = false`: no placement, no ciphertext, no audience; `run` asks for the value each time, gives it to the command alone and forgets it.
- `run --ask-missing` asks for the entries `--set-missing` would and stores nothing.
- `flake.safix.delivery.entries.<name>` takes `prompt` and `stored`.
- Every verb that reads or writes a stored value refuses an unstored entry with `safix::entry_not_stored`, or passes over it and says so.
- `check` notes, and `list` names, each entry a run asks for each time; a `run` record of the access log names what was asked for.

A repository declaring neither field, run without the flag, projects and behaves as before.

## Impact

- `modules/flake/safix/declaration-file.nix`, `options.nix`, `resolve.nix`, `unstored.nix` (new) and the store modules.
- `crates/safix-core/src/declaration_file`, `deliver`, `access`, `provider`, `check`, and `crates/safix/src/delivery.rs`, `grammar.rs`, `json`, `render.rs`.
- `schema/declaration-file`, `list`, `check` and `access-log-record`, each additively.
- `docs/guides/process-delivery.md` and the reference pages.
