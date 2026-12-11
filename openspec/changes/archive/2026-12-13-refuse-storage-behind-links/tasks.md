# Tasks

## 1. One walk

- [x] 1.1 Move the component walk from `check.rs` into `workspace.rs` as `unwalkable`, judging `.git`, empty, `.` and `..` by name below a missing component too, and add `beneath`, the refusal `Error::StoragePathUnwalkable` with `safix::storage_path_unwalkable` and its prose.
  Make `Workspace::absolute` and `Workspace::vault_absolute` walk and return `Result`, with no unchecked form outside `workspace.rs`, and route `read_relative`, `read_vault_relative` and `stage_vault_rules` through them.
  Verify `cargo test -j 2 -p safix-core --lib -- workspace::`.
  Done: 6 passed, one of them new (`the_walk_stops_at_links_git_and_non_plain_components`: a linked ancestor, a linked last component, `.git`, `..`, an absolute path, a missing tail, and `.git` below a missing component).
  Drill: matching `.gitx` instead of `.git` turned it red with `None` where `Some(Blocked { at: "secrets/.git", barrier: GitDirectory })` was expected; restored by undoing that one edit.

## 2. Every site

- [x] 2.1 Fix every caller the compiler named (`adduser`, `age_audience`, `bridge`, `check`, `deliver`, `edit`, `enroll`, `enroll/proof`, `fix`, `generate`, `group`, `import`, `provider/session`, `rotate`, `set`, `stamps`, `main.rs`, `picker`), turning the closures that asked `exists()` into loops through `Workspace::vault_exists`.
  Route the `.sops.yaml` and `.sops.yaml.new` writes of `adduser`, `fix`, `group`, `import` and `init` through `Workspace::absolute`; walk the declaration file and its `.proposed` candidate in `declaration_file::edit::write_checked`, and a `safix.toml` found at the root in `declaration_file::find`.
  Verify `cargo check -j 2 -p safix --all-targets`.
  Done: it passes.
- [x] 2.2 Add `storage_paths` and `Workspace::refuse_unwalkable_storage`, call it first in `set::run_committing`, `set::run_missing`, `generate`'s walk, `edit::run`, `fix::run`, `import::plan` and `enroll::run`; walk every touched path at the top of `set::refuse_bad_repository_state`; walk every output, record and stamp in `generate`'s preflight.
- [x] 2.3 Have `check::fenced` iterate `storage_paths` through the shared walk, files included, and keep reporting.
  Verify `cargo test -j 2 -p safix-core --lib`.
  Done: 783 passed.

## 3. Tests

- [x] 3.1 Add `crates/safix/tests/storage_links.rs`: for a linked ancestor (`secrets`), a linked root (`secrets/safix`) and a placement under `.git`, `set`, `generate`, `fix`, `import`, `get` and `run`, and a vault-rooted `set` and `get`, each exit non-zero with `safix::storage_path_unwalkable`, leave the directory beyond the barrier byte for byte as listed before, leave no staging root and no `.safix-tmp.` candidate, and print no value; `fix` leaves `.sops.yaml` unchanged, `import` leaves its source, `run` starts no command; a linked `safix.toml` is refused before its contents are read.
  Verify `PATH="$(cat /tmp/typed-agree/sandbox-path)$PATH" cargo test -j 2 -p safix --test storage_links`.
  Done: 9 passed.
- [x] 3.2 Drill the write and read paths together: make `unwalkable` answer nothing.
  Run `cargo test -j 2 -p safix --test storage_links -- set_refuses get_refuses`.
  Observed: `set_refuses_storage_behind_a_link_or_inside_git` red with `outside/safix/users/alice/secrets.yaml` created beyond the linked `secrets`, holding `mail-password: ENC[AES256_GCM,…` ciphertext; `get_refuses_to_read_through_a_link_or_inside_git` red with `get` succeeding over the linked ancestor, having read the document beyond it; restored by undoing that one edit.
- [x] 3.3 Drill the declaration file: comment out the walk in `declaration_file::find`.
  Observed: `a_declaration_file_that_is_a_link_is_refused_before_it_is_read` red with `declaration_file_unparsable`, the outside file having been parsed; restored by undoing that one edit.
- [x] 3.4 Run the suites that touch storage.
  Verify `PATH="$(cat /tmp/typed-agree/sandbox-path)$PATH" cargo test -j 2 -p safix --test write_path --test generators --test typed_generators --test import --test init --test process_delivery --test shared_entries --test vault_commit_ordering --test vault_invariants --test vault_lock_bump --test vault_migration --test vault_opaque_names --test vault_reads --test vault_scratch_rules --test vault_workspace --test migrate --test raw_age_roster --test declaration_file --test stranded_values --test json_output --test read_path --test set_missing --test editor --test enrollment --test group --test rotation --test onboarding --test storage_links`.
  Done: every binary passed except one test of `typed_generators`, `a_command_has_no_network_unless_declared`, which failed under that parallel load and passed run alone (`cargo test -j 2 -p safix --test typed_generators -- a_command_has_no_network`); it probes a loopback listener from the sandbox and touches no storage path.
- [x] 3.5 Lint.
  Verify `cargo clippy -j 2 -p safix --all-targets -- -A clippy::format_push_string` and the same for `-p safix-core --all-targets`.
  Done: clean; the lint allowed on the command line fires only in `crates/safix-core/src/ciphertext.rs`, which this change does not touch.

## 4. Documentation

- [x] 4.1 Add the `safix::storage_path_unwalkable` row to `docs/reference/refusals.md`, the section on a cloned repository and the walk-then-open residual to `docs/concepts/threat-model.md`, and the section on links and `.git` to `docs/concepts/storage-layout.md`.
- [x] 4.2 Correct task 3.5 of `report-stranded-values`, which left the writers unguarded.
