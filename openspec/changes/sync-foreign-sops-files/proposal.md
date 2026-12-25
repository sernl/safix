# Proposal

## Why

A project beside this one, or an older setup, often keeps its secrets in a SOPS file of its own.
safix could not keep an entry and a value in such a file from drifting apart, because it writes only the files it governs.

## What Changes

- A `sops-file` store target, declared under `flake.safix.sopsFile.mappings`, with the four modes, converged by `safix sync sops-file` and compared by `safix audit sops-file`.
- A mapping names a file and the path to one value in it.
- A write runs `sops set --value-stdin` on a copy beside the file and replaces the file only when the value is encrypted, nothing else changed and it decrypts to what was sent.
- The file's recipients and data key are never changed, and no key is removed.
- Refused: a file safix governs, an absent file, one no identity opens, a key the file's own rules leave readable, a path that does not end at one value.
- The refusals every later registered target shares get their own codes, `safix::store_*`.
- `sops-file` becomes a reserved mapping word.

## Impact

- `crates/safix-core/src/sops_file.rs` and `foreign.rs`, new; `ciphertext.rs`, `sops/document.rs`, `target_report.rs`, `error/`.
- `modules/flake/safix/sops-file.nix`, new; `store-target.nix` gains whole-mapping and settings refusals.
- `crates/safix/tests/sops_file.rs`, `checks.safix-sops-file` and `checks.safix-store-targets`, new.
- `docs/guides/sops-files.md`, new.
