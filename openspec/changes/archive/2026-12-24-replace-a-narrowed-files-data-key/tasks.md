# Tasks

## 1. The defect

- [x] 1.1 Establish whether a value written after a narrowing is readable with a data key the removed recipient held, against the built command with fixture identities the test mints.
  Verify `cargo test -j 3 -p safix --locked --test data_key_replacement`, with data-key replacement switched off in `write_candidate` and `fix`.
  Done: all four tests failed; the removed fixture recipient read the value written by `set`, by `generate --regenerate` and by `rotate`, and the value of the file `fix` had narrowed.

## 2. The fix

- [x] 2.1 Re-encrypt a SOPS file under a new data key after a `fix` re-wrap that removed a recipient, on the sequential and the fanned-out path, and keep the data key when no recipient left.
  Verify `cargo test -j 3 -p safix --locked --test data_key_replacement -- fix_replaces a_vault_rooted`.
  Done: passed, including the vault layout and a hand `sops set` after the narrowing; a `fix` that narrows nothing leaves every value's ciphertext unchanged.
- [x] 2.2 Draw a new data key for an existing SOPS file whenever the shared write path writes a new value into it under the key it inherited, once per file per generator run, and not when the value is unchanged.
  Verify `cargo test -j 3 -p safix --locked --test data_key_replacement`.
  Done: 5 passed, including `set`, `generate --regenerate` and `rotate` after a narrowing made the way 0.6.0 makes it.
  Drill: switching the replacement off turned every test red; restored by undoing those two edits.
- [x] 2.3 Replace the assertions that a write leaves other values' ciphertext byte-identical with assertions on their values, in `write_path.rs` and `generators.rs`.

## 3. Documentation and checks

- [x] 3.1 State the behaviour, the exposure in 0.2.0 through 0.6.0 and the remedy in `docs/concepts/threat-model.md`, `docs/concepts/custody.md`, `docs/guides/after-removing-access.md`, the `fix`, `set`, `generate` and `rotate` references, `docs/reference/refusals.md`, `safix fix -h`, `safix set -h` and `fix`'s standing paragraph.
- [x] 3.2 Verify `openspec validate replace-a-narrowed-files-data-key --strict`.
  Done: valid.
- [x] 3.3 Verify `cargo test -j 3 -p safix --locked --test data_key_replacement --test write_path --test rotation --test generators --test typed_generators --test group --test import --test vault_commit_ordering --test stranded_values --test sync_path --test enrollment --test subjects --test read_path --test json_output` and `cargo clippy -p safix-core -p safix --all-targets -- --deny warnings`.
  Done: 5, 26, 12, 4, 11, 24, 4, 10, 10, 6, 16, 20, 2 and 8 passed, none failed; clippy reports nothing in the changed code (two findings elsewhere in the tree, in work under way at the time).
- [x] 3.4 Name `safix set` and `safix rotate` as the revocation in the `.sops.yaml` header, and a direct `sops` edit only after `sops rotate --in-place <file>`, in `policy-header.txt`, `policy.nix` and `fixture-policy.yaml` together.
  Verify `cargo test -j 3 -p safix --locked --test declaration_file` and `cargo test -j 3 -p safix-core --locked --lib declaration_file`.
  Done: 12 and 66 passed; a policy carrying the 0.6.0 header makes `check --json` exit 1 with `safix::check::policy_differs`, and one `fix --yes` changes `.sops.yaml` alone, its uncommented lines unchanged, after which `check` reports no policy drift.
