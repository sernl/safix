# Proposal

## Why

A repository root named by `SAFIX_REPO_ROOT` through a symbolic link is refused, while a vault root named by `SAFIX_VAULT_ROOT` through one was accepted and used as given.
The storage-walk rule exists so that a link planted in a repository someone cloned cannot carry a value outside it.
The vault root is named by the operator, but the name is commonly copied from the cloned repository's own instructions, and a name such as `./vault` or `../project/vault` passes through directories the clone controls.
safix cannot tell a link the clone planted on that path from one the operator made, any more than it can for `SAFIX_REPO_ROOT`, and the walk from the vault root down checks nothing above it.
A link anywhere on the named path would redirect every ciphertext write to wherever it points, as long as that place is a repository's top level.
Accepting the name as given also left two namings of the vault in play, the named one and the canonical one git reports.

## What Changes

- **BREAKING** A vault root named by `SAFIX_VAULT_ROOT` is walked from the filesystem root with `symlink_metadata`, as `SAFIX_REPO_ROOT` already is; a symbolic link anywhere on it is refused with `safix::storage_path_unwalkable`, naming the root as given, the link, and the resolved path, and telling the operator to set `SAFIX_VAULT_ROOT` to the resolved path.
  On macOS that includes a vault under `/tmp` or `/var`.
- A vault root named without a link is taken in its canonical form.
- An empty `SAFIX_VAULT_ROOT` counts as unset, as the environment reference says of every variable.
- Links inside the vault are refused as before.

## Impact

- `crates/safix-core/src/git.rs`, `workspace.rs`, `error/prose.rs`, `error/mod.rs`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`, `docs/guides/vault.md`.
- `crates/safix/tests/root_links.rs`.
