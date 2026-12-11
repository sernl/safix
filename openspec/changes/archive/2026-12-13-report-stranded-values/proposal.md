# Proposal

## Why

A grant, custody or carrier change moves an entry to the file of its new audience.
When nothing else was placed in the old file, no placement names it any more, so it drops out of the governed set: `fix` does not re-wrap it, and it stays encrypted to the old audience.
Since 0.4.0, under both the flake and the `safix.toml` resolver, `check` and `audit` have said nothing about such a file.
An entry held by alice and bob in a shared file and narrowed to alice alone leaves bob able to decrypt the old value, with no report.
`check` reported a leftover only when the old file was still in use by another placement (an unclaimed value) or the entry was a shared one (a stray copy).

`fix` does not move a value when an audience changes, and was never meant to remove a source: it re-wraps and regenerates the policy, and states that it does not mint, delete or declare.
So the defect is a missing report, not a missing removal.

## What Changes

- `check` walks the encrypted storage root, and with a vault declared also the declaration-root tree a migration empties, and reports every ciphertext file no placement names as a failing finding, `safix::check::stranded_value`.
  The finding names the file, what it holds (declared entry names, or keys as they sit where no entry answers to them), who can open it beyond the current audience of what it holds (declared subjects, and raw recipients for keys no subject holds, such as a removed user's), and what mints a fresh value for each declared entry.
  Readers come from the file's own SOPS metadata or raw age header; nothing is decrypted.
- The remedy states that removing the file keeps later checkouts from carrying it and does not take it out of git history, and names `safix set` or `safix generate --regenerate` for each entry before `git rm` of the file.
- `fix` stays as it is and never removes such a file.
  Whether its value matches the one now placed is something only a decryption answers, and a file the old audience can open is theirs whether or not a twin exists.
- Files the layout puts outside placements are not reported: files under the plaintext-output and generator-record roots (public outputs, definition, stamp and audience records), files named through `extraGovernedFiles`, the policy, the vault's own files outside its `secrets` bucket, a readable twin a vault migration has not moved yet (already `vault_relocation_pending`), names no ciphertext format claims, symbolic links, and `.git`.
- `flake.safix.lib.governedFiles` and the declaration-file projection gain `encryptedRoot` and `readableRoot`, the trees the walk covers.
- `check --explain` and the `entries` of `check --json` mark an entry whose earlier value is stranded, as `strandedIn`.
- `schema/check.schema.json` gains the finding's shape and the entry field, which is additive under `check/1`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `safix-cli`: `check` reports encrypted files no placement names, and its explanation marks the entries whose earlier value one holds.

## Impact

- `crates/safix-core/src/check.rs`, `check/codes.rs`, `model.rs`, `declaration_file/resolve.rs`; `crates/safix/src/render.rs`, `json/check.rs`, `json/explain.rs`; `modules/flake/safix/default.nix`; `schema/check.schema.json`.
- A tree that carries such a file today fails `check` after upgrading, which is the point; the remedy names how to clear it.
- `docs/guides/after-removing-access.md`, `docs/concepts/threat-model.md`, `docs/concepts/storage-layout.md`, `docs/reference/json-output.md`.
