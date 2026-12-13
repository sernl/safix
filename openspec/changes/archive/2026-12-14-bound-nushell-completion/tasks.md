# Tasks

## 1. Observe nushell

- [x] 1.1 Drive nushell 0.116.1 on a pseudo-terminal with the script saved where `$nu.user-autoload-dirs | first` points, a nix stub that sleeps thirty seconds, Tab on `safix get alice `, then Ctrl-C.
  Done: the stub ran its full thirty seconds after the Ctrl-C and the next line ran only after it ended (30.27 s and 30.33 s after the keystroke).

## 2. A deadline on an evaluation

- [x] 2.1 Give `Nix` in `crates/safix-core/src/nix.rs` an optional deadline: with it set, the evaluation's output is read on a thread, the child is polled, and a child still running at the deadline is killed and reaped, failing as `NixEvalFailed` with a `TimedOut` cause; the child keeps the caller's process group.
  Verify `cargo test -j 2 -p safix-core --lib nix::tests`.
  Done: 6 passed, including `an_evaluation_past_its_deadline_is_killed`.
  Severity drill: delete the kill and the reap; the test must fail on the stub still running; revert.
  Done: it failed with "the evaluation is still running"; reverted.
- [x] 2.2 Read `SAFIX_COMPLETION_DEADLINE` in `crates/safix/src/complete/names.rs` and set the deadline once for the whole run.
- [x] 2.3 Set the variable in `crates/safix/src/complete/safix.nu`, to the operator's value or ten.

## 3. Hold it

- [x] 3.1 Add `nushell_bounds_a_slow_completion` to `crates/safix/tests/completion_shells.rs`: an interactive nushell with the script in its autoload directory, a Tab that starts a sixty-second evaluation, Ctrl-C, the evaluation gone within thirty seconds, then the next line run within two seconds of that.
  Verify `SAFIX_TEST_REQUIRE_SHELLS=1 cargo test -j 2 -p safix --test completion_shells` with bash, zsh, fish, nu and setsid on `PATH`.
  Done: 9 passed, `an_interrupt_abandons_a_slow_completion` among them, so bash, zsh and fish still give the line back on Ctrl-C.
  Severity drill: drop the variable from the script's `with-env`; the test must fail with "nu: the evaluation outlived its ten-second deadline"; revert.
  Done: it failed with that message after 38.50 s; reverted.

## 4. Say so

- [x] 4.1 State in `docs/reference/cli/tooling.md` and the `completions -h` text what Ctrl-C does during a Tab in each shell and the nushell deadline, and add `SAFIX_COMPLETION_DEADLINE` to `docs/reference/environment.md`.
