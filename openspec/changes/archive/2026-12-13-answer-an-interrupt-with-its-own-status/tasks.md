# Tasks

## 1. An interrupted run ends with the signal's status

- [x] 1.1 Record the status of `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` inside the signal handler (`signal_hook::flag::register_usize`) in `crates/safix/src/abort.rs`, read by `abort::received`.
- [x] 1.2 In `crates/safix/src/main.rs`, when a run ends in a refusal after such a signal, sweep the scratch registry and exit with the signal's status without reporting the refusal.
- [x] 1.3 Add `a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption` to `crates/safix/tests/abort_residue.rs`: a group `SIGINT` sent once sops is seen running under `set`, asserting 130, no "sops could not create", and a pristine tree.
  Drill (the runtime without 1.1 and 1.2, two CPUs loaded with `yes`): 18 of 40 runs red, each `left: Some(1)` with "safix: sops could not create secrets/safix/shared/alice,bob/secrets.yaml".
  With the change, same load: 0 of 40.

## 2. A signal that arrives while a subprocess runs is seen after it

- [x] 2.1 Move the record into `safix_core::scratch::signal_record`, written inside the signal handler, and have `scratch::interrupted` read it after every subprocess a write waits on; clear it when the signal is forwarded to a `safix run` child.
- [x] 2.2 Remove the half-second pauses from the residue drills' `interrupt` sops shim: it signals the run and then completes the encryption at once.
  Ordinary runs: `abort_residue` 10 passed, `migrate` 20 passed.
- [x] 2.3 Hold the check at its seams with unit tests that need no scheduling: `scratch::tests::a_signal_recorded_at_delivery_stops_the_next_check` and `abort::tests::a_signal_claimed_by_a_delivery_child_is_cleared_from_the_record`.
  Drill: ignoring the delivery record in the check turned the first red (`left: None`, `right: Some(143)`); dropping the clear on forwarding turned the second red (`left: 130`, `right: 0`); restored, both green.
  The integration drill that disabled the record did not go red (0 of 30, test pinned beside `yes`): real sops takes long enough after the signal for the handler thread to run, so only the unit tests can show the record's effect.
