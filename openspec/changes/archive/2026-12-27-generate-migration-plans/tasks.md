# Tasks

## 1. The generator

- [x] 1.1 Read agenix's rules and hosts, agenix-rekey's hosts and sops-nix's hosts and SOPS metadata, and write `plan.json`, `declarations.nix` and, when every audience is people, `declarations.toml`.
- [x] 1.2 Evaluate the rules file under `restrict-eval` confined to its repository, and resolve relative rules, hosts and flake paths before nix reads them.
- [x] 1.3 Trace a flake's store copies back to the flake's files under any store directory.
- [x] 1.4 Declare agenix's `symlink = false` as `delivery = "copy"` and an agenix-rekey generator's `tags` as the safix generator's `tags`, each emitted by one function in `generate.rs`; report generator `dependencies`.
  Recorded, not observed: both options are added on other branches of this release, and the declarations they appear in are evaluated only after those branches merge.

## 2. Verification

- [x] 2.1 Verify `cargo test -j 2 -p safix --locked --test migrate_plan`, including the rules-file restriction, the unnamed key, the host configuration, agenix-rekey, sops-nix, the committed declarations and the `--flake` path with a store of the test's own, and `cargo test -p safix-core --locked --lib -- migrate`.
  Done: `migrate_plan` 12 passed and `migrate` 25 passed; the unit tests of `migrate` passed.
- [x] 2.2 Verify `nix build .#checks.x86_64-linux.safix-migrate-plan-declarations`.
  Done: passed; with one grant removed from the committed agenix declarations the check failed with a diff, and passed again once restored.
- [x] 2.3 Verify `nix build .#checks.x86_64-linux.safix-guide-migrating-snippets`, and run `examples/migrating-from-agenix/walk.sh` through `walk-harness.sh` against the built command.
  Done: the snippets check passed and the walk exited 0.
- [x] 2.4 Verify `nix build .#checks.x86_64-linux.safix-example-walk-migrating-from-agenix`, which runs the walk against the release package.
  Done: passed.
- [x] 2.5 Verify `cargo clippy -p safix -p safix-core --all-targets -- --deny warnings`.
  Done: no warnings.
- [x] 2.6 Verify `openspec validate generate-migration-plans --strict`.
