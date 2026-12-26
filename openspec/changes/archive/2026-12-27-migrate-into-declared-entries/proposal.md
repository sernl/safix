# Proposal

## Why

`safix migrate` writes the values it converts into files the plan names and a module declaring how each deploys, or into `safix.importedSecrets`.
None of those is a declared, policy-governed safix entry: a migrated value has no holder, no audience the repository's own declarations state, no definition stamp, and none of the checks `safix check` runs over declared entries.
Moving it into one afterwards means decrypting it again by hand.

## What Changes

- A plan may set `deploymentTarget` to `declared`.
  Each entry's `destination` is then `{"user": "<holder>"}`, and the value lands in the entry that person holds under the entry's name, resolved through the repository's declarations in the selected profile, in a flake or in `safix.toml`.
- The plan's `recipients` must equal the entry's declared audience; a difference is refused with the keys either side lacks.
  `deployment`, `templates` and `deploymentOutput` are refused for this target.
- Every value is written into a candidate of its declared file the way `safix set` writes one, read back under `targetIdentities` and compared byte for byte; only then are the candidates moved into place, their stamps recorded, the receipt published and everything committed in one commit.
  Any failure before the commit restores every file, removes what the run created and unstages what it staged.
  No journal is written, and `--abandon` refuses such a plan.
- An entry already holding the source's value is reported as already held; one holding a different value is refused.
- The plan and receipt schemas gain the target and its entry shapes; `deploymentOutput` is required for the other three targets only.
- `safix migrate -h`, the migration-plan reference and the migration guide describe the target.

## Impact

- Breaking for library users: `safix_core::migrate::run` takes a third argument, the function that discovers the workspace.
  The plan and receipt schemas change shape for `deploymentOutput` and gain a `declared` variant.
- `crates/safix-core/src/migrate.rs`, `migrate/declared.rs` (new), `set.rs` (`write_candidate_as`), `git.rs` (`Git::unstage`).
- `crates/safix/src/main.rs`, `usage.rs`.
- `schema/migration-plan.schema.json`, `schema/migrate-receipt.schema.json`.
- `docs/reference/migration-plan.md`, `docs/guides/migrating-from-sops-nix-and-agenix.md`.
- `crates/safix/tests/migrate_plan.rs` (new).
