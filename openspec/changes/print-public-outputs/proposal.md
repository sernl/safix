# Proposal

## Why

`safix run` and `safix env` deliver a public output from its plaintext file.
`safix get` and `safix view` looked for it in the encrypted document its generator's secrets are in, where it never is, and refused with "document key does not exist".

## What Changes

- `get`, `view` and the picker's preview read a public output from its plaintext file, at the vault root when a vault is declared.
- For a public output that has not been minted, `safix::no_value_yet` names that file and `safix generate`.

## Impact

- `crates/safix-core/src/workspace.rs`, `crates/safix/src/main.rs`, `crates/safix/src/picker/mod.rs`.
