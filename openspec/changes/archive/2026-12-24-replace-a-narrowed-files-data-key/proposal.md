# Proposal

## Why

A SOPS document has one data key, wrapped once per recipient.
`sops updatekeys`, which `safix fix` runs to re-wrap a file to its declared audience, keeps that data key, and so does `sops set`, which every safix write into an existing keyed file runs.
Someone taken out of a file's audience can still unwrap the data key from any earlier commit that named them, with their own identity.
With that key and read access to the repository they can decrypt every value written into the file after their removal, including the new values the revocation rule tells the operator to mint.
An integration test reproduced this against the built command for `set`, `generate --regenerate` and `rotate` after a narrowing made the way 0.6.0 makes it.
Every release from 0.2.0 through 0.6.0 is affected.

## What Changes

- `safix fix` reads each SOPS file's recipients before and after its re-wrap, and re-encrypts a file that lost a recipient under a new data key with `sops rotate`, in the same uncommitted diff.
  A re-wrap that only adds recipients keeps the data key.
- Every write of a new value into an existing SOPS file through the shared write path (`set`, `edit`, `import`, `sync`, `generate`, `rotate`) re-encrypts that file under a new data key before verifying the value, so a file narrowed by an earlier version, or by hand, is covered without any record of the narrowing.
  A generator run draws one new data key per file however many values it writes there; a write that changes nothing replaces nothing; a file created by the run, a value encrypted afresh and a raw age file already have a key no earlier recipient holds.
- Every value of such a file gets new ciphertext, so the diff of a write covers the whole file.
- `fix`'s standing paragraph, `safix fix -h`, `safix set -h`, the threat model, the custody page, the `fix`, `set`, `generate` and `rotate` references and the after-removing-access guide state the new behaviour, the exposure up to 0.6.0, and what an operator who removed someone under it does now.
- The `.sops.yaml` header names `safix set` and `safix rotate` as the way to revoke, and a direct `sops` edit only after `sops rotate --in-place <file>`, in place of naming `sops <file>` as a revocation.
  A policy written by 0.6.0 is reported by `check` as `safix::check::policy_differs` until one `fix` rewrites its comment lines, changing no recipient and no ciphertext.
- No flag, refusal or finding is added.

## Impact

- `crates/safix-core/src/ciphertext.rs`, `set.rs`, `generate.rs`, `fix.rs`, `sops/mod.rs`.
- `crates/safix/src/usage.rs`.
- `crates/safix-core/src/declaration_file/policy-header.txt`, `modules/flake/safix/policy.nix`, `modules/flake/checks/fixture-policy.yaml`.
- `docs/notes/research/upstream-survey-2026-12/sops-and-sops-nix.md`, a dated correction.
- `docs/concepts/threat-model.md`, `docs/concepts/custody.md`, `docs/guides/after-removing-access.md`, `docs/reference/cli/drift-and-convergence.md`, `docs/reference/cli/writing-values.md`, `docs/reference/cli/generating-and-rotating.md`, `docs/reference/refusals.md`.
- `crates/safix/tests/declaration_file.rs`, a policy with the 0.6.0 header; `crates/safix/tests/data_key_replacement.rs`, new; `write_path.rs` and `generators.rs`, whose assertions that a write leaves other values' ciphertext byte-identical now assert their values instead.
