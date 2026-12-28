# Proposal

## Why

A team that keeps some values in OpenBao or 1Password can map them to safix entries, and `safix run` still refuses until somebody has run `safix sync` and committed the result.
A developer who only wants to start the application has to become somebody who writes the repository first.
secretspec answers this with provider chains, which name the store again beside the declaration, and which move on when a store is unreachable as well as when it is empty.

## What Changes

- An entry may declare `fallback`, a list of store targets in order, in nix and in `safix.toml`.
- A named target is read at the address its mapping of the entry already declares, by hand or through a mirror, so there is no second address vocabulary.
- `safix run`, `safix env` and `safix get` read a value from those stores while safix holds none, asking the next store only when one says the item does not exist.
- Every other answer ends the run with that store's refusal.
- Standard error names the entry and the store that answered, the access log records it, and `safix check` lists the entries that rest on a fallback.
- `--no-fallback` reads no store for one run.
- A store whose "no such item" can also mean "withheld" may not be named.
- The secretspec provider refuses such an entry rather than reading a store or answering `missing`, and no profile installs a value from one.
- The refusal of secretspec's `providers` names `fallback`.

Nothing changes for a repository that declares no `fallback`: its projection, its reports and its log records are the bytes they were.

## Impact

- Specs: `process-delivery`, `toml-declarations`, `secretspec-provider`, `access-log`, `safix-cli`, `secret-installation`, `store-hub`.
- `modules/flake/safix/fallback.nix`, `types.nix`, `resolve.nix`, `default.nix`, `declaration-file.nix`; the editor, `check` and access-log schemas.
- `crates/safix-core/src/declaration_file/fallback.rs`, `deliver/fallback.rs`, `deliver/mod.rs`, `endpoint.rs`, `access/`, `check.rs`, `provider/session.rs`, `error/`, and the pass, passage, KeePassXC, macOS keychain and AWS adapters.
- Public interface: `Placement::fallback`, `Fallback`, `deliver::prepare`, `deliver::holds_value`, `Plan::judge`, `Plan::pending`, `Plan::ask_stores`, `Plan::answered`, `Endpoint::vouch`, `Access::record_supplied`, `Finding::RestsOnFallback`, `Error::FallbackEmpty`, `Error::FallbackServerUnconfirmed`, `Error::FallbackConfigInRepository` and `Error::FallbackNotServed` are new, and `Error::ValueMissing` and `access::log::Record` gain a field.
