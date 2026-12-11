# Tasks

## 1. Decide report or removal

- [x] 1.1 Read how `fix` converges (`crates/safix-core/src/fix.rs`), what `relocation.rs` moves, `check.rs`, the `recipient-policy` spec and `docs/concepts/storage-layout.md`.
  Done: `fix` regenerates the policy and re-wraps the governed set; `relocation.rs` moves documents between the readable layout and a vault and nothing else; no command moves a value when an audience changes, and `fix`'s module documentation states it does not mint, delete or declare.
  So the defect is a missing report, and `fix` keeps never removing a file: whether a stranded file's value matches the one now placed is something only a decryption answers, and the operator may not hold an identity for both files.

## 2. The trees the walk covers

- [x] 2.1 Add `encryptedRoot` and `readableRoot` to `GovernedFiles` (`crates/safix-core/src/model.rs`), to `flake.safix.lib.governedFiles` (`modules/flake/safix/default.nix`, the vault bucket read off `resolve.vaultFile`), to the declaration-file projection (`declaration_file/resolve.rs`), to the test harness's stub projection, and to the renamed-root expectation in `modules/flake/checks/storage.nix`.
  Verify `cargo check -p safix --all-targets`.
  Done: it passes.

## 3. The finding

- [x] 3.1 Add `Finding::StrandedValue` and `safix::check::stranded_value`, and `stranded` in `crates/safix-core/src/check.rs`: walk the encrypted root, and the readable root under a vault, for files a ciphertext format claims that no placement, no governed file and no readable twin names; read what each holds and who it names from its structure and metadata; list readers outside the current audience of anything it holds.
  Verify `cargo test -p safix-core --lib -- check::`.
  Done: 27 passed, 6 of them new: a narrowed entry, a removed user, what a file holds deciding who is beyond (a leftover, a key no entry answers to beside one that does, plaintext), a raw age file's readers by tag, every file the layout puts outside placements left alone, and both trees under a vault.
- [x] 3.2 Drill the unit tests, each perturbation then restored from a saved copy of `check.rs`.
  Done, first batch: dropping the unanswered rule (`within` starting at `None`) turned `what_a_stranded_file_holds_decides_who_is_beyond` red with alice no longer beyond for the file holding `gone`; attributing a tag only when two declared keys carry it turned `a_stranded_raw_age_file_names_its_readers_by_tag` red with bob reported as `ssh-ed25519 ySQJdg`; matching the readable root by opaque key turned `under_a_vault_both_trees_are_walked_and_the_vaults_own_files_are_not` red with no mint and alice beyond; dropping the format filter turned `files_the_layout_places_outside_placements_are_not_stranded` red refusing `secrets/safix/README.md`.
  Second batch: dropping the governed set from what names a file and entering `.git` turned the layout test red reporting `ops-tooling.yaml` and `.git/objects/stray.yaml`; reporting readable twins turned the vault test red reporting `secrets/safix/users/alice/secrets.yaml`.
- [x] 3.3 Examine each configured root's components with `symlink_metadata` before opening it, and report a root that is, or sits under, a symbolic link or a `.git` directory as the failing finding `safix::check::storage_root_unwalkable` instead of walking it.
  A finding rather than a refusal, because the rest of the report stays true and `check` has no precedent of refusing over a linked path, and rather than silence, because a linked root is itself out of the ordinary.
  Verify `cargo test -p safix-core --lib -- check::`.
  Done: 30 passed, 3 of them new: a root that is a link out of the repository, an ancestor that is one, and a root inside `.git`, each holding a ciphertext-shaped file bob can open.
  Drill: making `unwalkable` answer nothing turned all three red; the linked root reported `secrets/safix/secrets.yaml` and `secrets/safix/safix/users/alice/secrets.yaml` read from outside the repository, the `.git` root reported `.git/safix/users/alice/secrets.yaml`, and the linked ancestor reported no unwalkable root (its outside file was then moved off the one path a placement names, so the drill would show it read); restored.
- [x] 3.4 Move the guard ahead of every read: `check::run` asks `fenced` after the policy, over both storage roots and the directory of every placed file, public output and generator record, and when anything is fenced reports it, the vault `.gitignore` and the tools, and reads no stored value.
  Add three full-run tests to `crates/safix/tests/stranded_values.rs`: `secrets` linked out of the repository with unreadable bytes at alice's and the shared placement, `secrets/safix` linked out likewise, and a placement inside `.git` holding unreadable bytes; each asserts a failing run with the finding naming the component, no refusal, no stranded finding, and no outside path in the output.
  Drill: disabling the early return turned all three red with `check` refusing over the unreadable bytes beyond the link or inside `.git` instead of reporting; the other seven stayed green; restored.
  This drill supersedes the variant in 3.3 whose outside file was moved after observation: the unit tests now call `fenced` directly, and the full-run tests are where an outside read shows.
- [x] 3.5 Establish what a writer does through a linked root, with one scratch run of `set alice wifi-psk` under the integration harness (scratch test deleted afterwards).
  Observed, with `secrets` linked out and with `secrets/safix` linked out: `set` encrypted the value through sops and wrote the 1676-byte ciphertext to the directory outside the repository, then `git add` refused with "pathspec … is beyond a symbolic link", `set` exited 1 naming the failed `git add`, and the ciphertext stayed outside; nothing was committed.
  The writers are now guarded by the change `refuse-storage-behind-links`: every path under the repository or vault root resolves through `Workspace::absolute` or `Workspace::vault_absolute`, which walk each component without following links, and each writer first calls `Workspace::refuse_unwalkable_storage` over every path the declarations name, refusing with `safix::storage_path_unwalkable` before any subprocess runs or staging exists.

## 4. Rendering, JSON and the account

- [x] 4.1 Render the paragraph (`crates/safix/src/render.rs`): the file, the entries, the readers outside the audience by name and by key, that removal does not take the file out of git history, `safix set` or `safix generate --regenerate` per entry, then `git rm -- <file>`; a leftover nobody else can open asks only for removal; a vault file names the vault repository.
  Add the JSON shape (`crates/safix/src/json/check.rs`, `schema/check.schema.json`) and the corpus example, and `strandedIn` on each entry of the account (`json/explain.rs`), printed by `--explain` as "an earlier value stranded in".
  Verify `cargo test -p safix --bin safix -- json:: render::`.
  Done: 30 passed, including the corpus test over every variant and the declaration-file test that no finding names the flake, and two new render tests: the paragraph under both declaration sources with its remedies in order, and a vault leftover asking only for removal.
- [x] 4.2 Drill: drop the explanation's `StrandedValue` arm.
  Done: `a_stranded_value_marks_every_carrier` turned red with no entry marked.
  Drill: rewording "out of git history" in the paragraph turned `a_stranded_file_names_its_readers_and_the_limits_of_removing_it` red on that line; restored.

## 5. Both declaration sources, end to end

- [x] 5.1 Add `crates/safix/tests/stranded_values.rs`: under a flake fixture, a narrowed shared entry (text, JSON, `--explain`), a removed user, an old file with a different value and with the identical value, each left byte-identical by `fix --yes`, and a converged tree; under `safix.toml`, a narrowed entry left alone by `fix --yes` and a removed user.
  Verify `cargo test -p safix --test stranded_values` with the sandbox `PATH`.
  Done: 7 passed.
- [x] 5.2 Drill the integration test, each perturbation restored from a saved copy.
  Done: making `fix` delete every file `check` reports stranded turned the two flake `fix` tests and the `safix.toml` narrowing test red, the old file gone (`NotFound` reading it back); renaming the finding's `inVault` field turned the flake narrowing test red with `Null` for `false`; dropping `stranded` from `check::run` turned six of the seven red, every one missing the finding, and left the converged-tree test green.
- [x] 5.3 Run the suites the change reaches.
  Done: `cargo test -p safix --test stranded_values --test json_output --test declaration_file --test shared_entries --test raw_age_roster --test subjects --test vault_migration --test vault_opaque_names --test vault_scratch_rules` passed 7, 24, 11, 3, 9, 6, 5, 1 and 6.

## 6. Documentation

- [x] 6.1 Correct `docs/guides/after-removing-access.md`, `docs/concepts/threat-model.md`, `docs/concepts/storage-layout.md`, `docs/reference/json-output.md`, `docs/reference/cli/drift-and-convergence.md` and the `check -h` text, including the unwalkable root.

## 7. Validation

- [x] 7.1 `openspec validate report-stranded-values --strict`.
  Done: the change is valid, after the requirement was split into four so that each states one behaviour.
