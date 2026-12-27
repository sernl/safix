# Tasks

## 1. Declarations

- [x] 1.1 Declare `flake.safix.recoveryKeys` and an entry's `recoverableBy`, resolve them into audiences, placements, recipients and the policy, and refuse each misuse, with `modules/flake/checks/recovery-keys.nix` over machines, groups, organizations, silos and a vault.
- [x] 1.2 Read `[recovery_keys]` and `recoverable_by` in both resolvers, with an accepted fixture that covers profiles, `extends`, shared, granted, generated, raw age, SSH, plugin and card keys, and a refused fixture per rule.
- [x] 1.3 Describe both in `schema/declaration-file.schema.json`, held to the parser by the schema agreement test.

## 2. Reports

- [x] 2.1 Add the three notes, the list of what each key opens to `check`, `fix` and `audit`, and `recoveryKeys` and `recoverableBy` to the JSON reports and their schemas.
- [x] 2.2 Print the commands that carry a value to its new file and clear the old one, and run them as printed in `crates/safix/tests/recovery_keys.rs`.

## 3. Documentation

- [x] 3.1 Write `docs/guides/recovery-keys.md` with its sample held to a fixture region, and update the concept, reference and CLI pages.

## 4. Verification

- [ ] 4.1 The checks `safix-rs-clippy` and `safix-rs-fmt`, and the `recovery_keys`, `declaration_file`, `stranded_values` and `json_output` tests pass.
- [ ] 4.2 The checks `safix-recovery-keys`, `safix-recovery-keys-decrypt`, `safix-declaration-file-agreement`, `safix-declaration-file-refusals`, `safix-json-schemas`, `safix-subjects` and `safix-guide-recovery-keys-snippets` build.
- [x] 4.3 `openspec validate add-recovery-keys --strict`.
