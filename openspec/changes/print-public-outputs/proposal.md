# Proposal

## Why

`safix run` and `safix env` deliver a public output from its plaintext file.
`safix get` and `safix view` looked for it in the encrypted document its generator's secrets are in, where it never is, and refused with "document key does not exist".

The secretspec endpoint answered such an entry as missing.
A mapping that pushes one into a store or into clan was refused as holding no value, while `safix audit` called an empty store agreeing.
A mapping that pulls into one, one-way or `two-way`, encrypted the store's value into a document nothing reads, committed it and reported success, and the public output stayed as it was.
`safix set` did the same, and `safix check` did not report the copy, because it counted the placement as claiming it.

## What Changes

- `get`, `view` and the picker's preview read a public output from its plaintext file, at the vault root when a vault is declared.
- For a public output that has not been minted, `safix::no_value_yet` names that file and `safix generate`.
- The secretspec endpoint serves it, and `safix sync` and `safix audit` read it, clan mappings included.
- **Breaking** (nix surface): evaluation refuses a `<target>-to-safix` or `two-way` mapping onto a public output, in both resolvers.

- `set`, `edit`, `import` and `migrate` into declared entries refuse a public output with `safix::public_not_editable`, before asking for a value, naming its file and the `safix generate` that mints it.
- `check` reports an encrypted copy of a public output as `safix::check::unclaimed_value`, with the command that removes it.

## Impact

- `crates/safix-core/src/workspace.rs`, `crates/safix/src/main.rs`, `crates/safix/src/picker/mod.rs`.
- `crates/safix-core/src/bridge.rs`, `converge.rs`, `provider/session.rs` and `declaration_file/stores.rs`.
- `modules/flake/safix/public-output.nix` and the six files that call it.
