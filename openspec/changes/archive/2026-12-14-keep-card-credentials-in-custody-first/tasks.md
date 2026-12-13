# Tasks

## 1. Reading the card

- [x] 1.1 Read the card's state from `ykman` 5.9.2's own default warnings and `Slot 8X (RETIREDn):` lines, and derive the changes from them.
  `cargo test -j 2 -p safix-core --lib -- enroll::`: 56 passed, including `a_factory_card_needs_every_step_in_order` and `only_a_default_the_card_reports_is_ever_changed_from`.
- [x] 1.2 Generate the management key with the factory key and PIN named and no prompt.
  `the_management_key_is_generated_and_protected_from_the_factory_values_alone` passes.

## 2. Checks before the card

- [x] 2.1 Validate policies and slot, evaluate the hook, read the declaration, refuse an enrolled card, verify the plugin, refuse an occupied slot, establish staging and read the record before any change.
  `every_check_before_the_card_refuses_with_its_own_code_and_changes_nothing` passes.
  Drill: ignoring `identity::require_supported`'s result turned it red.
- [x] 2.2 Refuse a re-run for an enrolled card and print the proof-only commands; `--slot` asks for another identity.
  `a_card_already_enrolled_is_refused_and_told_how_to_repeat_the_proof` passes; drill: `declares_anchor` returning false turned it red.

## 3. Custody first

- [x] 3.1 Commit the pending record before the first change, after the PUK, and as current after the PIN.
  `enrollment_provisions_generates_wires_and_commits_once` passes and reads the four custody commits before the ceremony's.
- [x] 3.2 Finish a pending record without generating again, for a run killed after each card change.
  `a_run_killed_after_each_card_change_is_finished_from_custody` passes for `change-management-key`, `change-puk`, `change-pin` and `generate`; drill: ignoring a pending record turned it red at the first step.
- [x] 3.3 Take a provisioned card's PIN from custody, else one prompt, and never submit a guess.
  `a_card_reporting_no_defaults_is_never_given_a_guessed_credential` passes; drill: deriving PIN and PUK defaults from the management-key line turned it red.
- [x] 3.4 Use an appended but unwired block rather than generating again.
  `an_identity_appended_but_never_wired_is_used_rather_than_generated_again` passes; drill: never reusing turned it red.

## 4. Refused PIN

- [x] 4.1 Map the plugin's `Invalid PIN (` ending to `safix::card_pin_rejected`.
  `a_rejected_pin_aborts_after_one_attempt` passes; drill: dropping the mapping gave `plugin_failed`.

## 5. Whole suite

- [x] 5.1 `cargo test -j 2 -p safix --test enrollment`: 24 passed; `--test delegation --test vault_commit_ordering --test vault_invariants --test declaration_file`: 3, 2, 4 and 11 passed.
- [x] 5.2 `cargo clippy -j 2 -p safix-core -p safix --all-targets -- --deny warnings`: clean.

## 6. Closing the remaining windows

- [x] 6.1 Note the slot in custody before the plugin runs, and read an occupied noted slot back with `age-plugin-yubikey --identity --serial <serial> --slot <n>` on the next run.
  `a_run_killed_after_each_card_change_is_finished_from_custody` passes at `generate` with one key in slot 1 and one PIN attempt; drill: writing no note turned it red at `generate`.
- [x] 6.2 Judge enrollment on the committed declaration, so a run whose declaration commit did not land is finished.
  `a_forced_declaration_commit_failure_reports_the_half_landed_state_and_a_retry_completes_it` passes; drill: judging on the working copy turned it red with the edit left staged.
- [x] 6.3 Read both hooks through `safix` with `or null`.
  `a_flake_without_an_enroll_hook_enrolls_as_one_with_it_unset` passes, and the preflight test still refuses a declared hook that fails; drill: reading `safix.enrollHook` directly turned the first red.
- [x] 6.4 `cargo test -j 2 -p safix-core --lib -- enroll:: nix:: workspace:: git::`: 75 passed; clippy on both crates, all targets, `--deny warnings`: clean; `cargo fmt --all --check`: clean; `openspec validate --all --strict`: 43 passed.
- [x] 6.5 Keep the generation note for a card without custody in `$XDG_STATE_HOME/safix/enroll/<serial>`, mode 0600, and read it on resume.
  `a_card_without_custody_keeps_its_generation_note_in_the_state_directory` passes; drill: writing no local note turned it red at the note's path.
- [x] 6.6 Generate into a noted slot left without a certificate, skip any other slot holding a key without one, and refuse a named one with `safix::card_slot_holds_key`.
  `a_key_without_its_certificate_is_replaced_only_when_a_run_noted_it` passes; drill: dropping the `piv keys info` probe turned it red with no refusal.
