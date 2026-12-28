# Proposal

## Why

A vault exists so that its host learns no person's, entry's or audience's name, and `docs/concepts/threat-model.md` says it learns none.
Commits at the vault root carried the message the same commit has without a vault, such as `chore(safix): set db-password for alice`, which the host reads beside the opaque file names.

## What Changes

- Every commit safix makes at a declared vault's root has the message `chore(safix): update the vault`.
  This covers `set`, `edit`, `import`, `generate`, `rotate`, `migrate`, `enroll` and the store and clan targets that write into safix.
  `prune` keeps its message, which holds a count alone.
- Commits at the declaration root, and every commit with no vault declared, are unchanged.

Commits already in a vault keep their messages; safix rewrites no history.

## Impact

- `crates/safix-core/src/workspace.rs` and the verbs that commit at the vault root.
- `docs/guides/vault.md`.
