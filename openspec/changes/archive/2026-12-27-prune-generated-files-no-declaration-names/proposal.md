# Proposal

## Why

clan's `vars` and agenix-rekey clean up what a removed declaration left behind.
In safix, removing or renaming a generated entry left its definition record, its `.stamps` and `.audience` records and any public output in the repository, unreported, and `check` judged later runs against them.

## What Changes

- `check` reports each file under the plaintext-output root or the generator-records root that no placement names as `safix::check::generated_orphan`, in the text report and in `check/1`.
- `safix prune [--yes]` removes exactly those files: it lists them, asks once, declines on anything but yes, end of input included, unless `--yes`, removes them, and commits the tracked ones in one commit.
  A declined removal is refused with `safix::prune_declined` and removes nothing.
- A ciphertext document is never removed by `prune`; a stranded one stays `check`'s `safix::check::stranded_value`, because it may hold the only copy of a value.
- `GovernedFiles` carries the two roots, so both resolvers state them.

## Impact

- `crates/safix-core/src/check.rs`, `check/codes.rs`, `prune.rs` (new), `model.rs`, `workspace.rs`, `declaration_file/resolve.rs`, `error/*`, `lib.rs`.
- `crates/safix/src/main.rs`, `grammar.rs`, `usage.rs`, `json/check.rs`, `render.rs`.
- `modules/flake/safix/default.nix`.
- `docs/reference/cli.md`, `docs/reference/cli/drift-and-convergence.md`, `docs/reference/json-output.md`, `docs/reference/refusals.md`, `docs/guides/generators.md`.
- `crates/safix/tests/derived_values.rs`, `crates/safix/tests/harness/mod.rs`.
- Public interface, breaking: `GovernedFiles` gains `public_root` and `records_root`, which a governed-files document must carry; `check::Finding::GeneratedOrphan`, `check::orphaned_files`, `prune::run` and `Error::PruneDeclined` are new.
