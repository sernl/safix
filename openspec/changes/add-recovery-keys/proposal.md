# Proposal

## Why

A person's recovery recipients open everything that person holds.
There is no way to keep one more key for a few chosen values, such as a production password that must stay readable when its holder is unreachable, without giving that key the rest of the holder's secrets or declaring a person who does not exist.

## What Changes

- `flake.safix.recoveryKeys.<name>.{recipient,note}` and `[recovery_keys.<name>]` in `safix.toml` declare a key that is nobody's; the note is required.
  `recoverableBy` on an entry, `recoverable_by` in `safix.toml`, names the keys that open that entry.
- A named key joins the entry's audience as an element of its own, so the entry's file, its rule, its raw age audience record and what `safix fix` does all follow from the existing derivation.
- Refused by both resolvers: a key an entry names and nothing declares, a name another subject has, a recipient another subject or recovery key has, a missing or empty note, a key granted to or put in a group, a key named on a public output, and one key named from two sides of a silo set.
- `safix check`, `fix` and `audit` end with every recovery key and every entry it opens; `check --json`, `audit --json` and `list --json` carry the same.
  Three notes join the findings: `recovery_key_unused`, `recovery_key_pending` and `recovery_audience_changed`, the last with the commands that carry a value to its new file.
- A guide, and the concept and reference pages.

A repository that declares no recovery key projects what it did, byte for byte, and prints the same reports.

## Impact

- `modules/flake/safix/{types,options,default,resolve,policy,declaration-file,checks}.nix`.
- `crates/safix-core/src/declaration_file/*`, `check.rs`, `check/codes.rs`, `model.rs`, `recipient.rs`, `declared.rs`, new `recovery.rs`.
- `crates/safix/src/{main,render,usage}.rs`, `json/*`, `crates/safix/tests/recovery_keys.rs`.
- `schema/{declaration-file,check,audit,list}.schema.json`.
- `docs/guides/recovery-keys.md` and the pages it is linked from.
