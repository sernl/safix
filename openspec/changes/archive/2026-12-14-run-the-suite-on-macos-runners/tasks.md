# Tasks

## 1. Which tests need the envelope

- [x] 1.1 Run the whole suite with the probe forced to answer no and record every failing test.
  `SAFIX_TEST_UNRESOLVABLE=bubblewrap cargo test -j 2 -p safix --tests --no-fail-fast` in a shell carrying the suite's backends: 29 tests failed across `abort_residue`, `generators`, `json_output`, `memory_backing`, `rotation`, `sandbox`, `syscall_proof`, `typed_generators` and `value_pipe`, each refused `sandbox_unavailable`; the same nine targets without the forcing variable failed only the two `rotation` tests, for want of `openssl` in that shell.

## 2. The skip and the requirement

- [x] 2.1 Add `harness::envelope_applies` and `harness::envelope_or_skip`, and gate the 29 tests on it; replace `typed_generators.rs`'s `installed("bwrap")` gates with it.
  `cargo clippy -j 2 -p safix --tests --locked -- --deny warnings` and `cargo fmt --all -- --check` are clean.
- [x] 2.2 With the probe forced to no and the requirement unset, the suite passes and records exactly the 29 tests.
  `SAFIX_TEST_SKIP_LOG=/tmp/skips.log SAFIX_TEST_UNRESOLVABLE=bubblewrap cargo test -j 2 -p safix --tests --no-fail-fast` exited 0 with 29 lines in the skip log, one per test of 1.1.
- [x] 2.3 Drill: the same run with `SAFIX_TEST_REQUIRE_SANDBOX=1` fails each gated test by name.
  `value_pipe` and `sandbox` failed 1 and 3 tests, each saying `<target>::<test> needs the generator envelope, the runtime's probe says it cannot be applied here, and this run requires it`.
- [x] 2.4 Drill: a probe run that fails for another reason fails the test rather than skipping it.
  `SAFIX_TEST_UNRESOLVABLE=coreutils` failed `value_pipe::a_generated_value_reaches_sops_the_same_way` with `the envelope probe's run failed for a reason other than the envelope` and `safix::generator_failed`.
- [x] 2.5 Set the requirement on linux through `suiteEnv` in `modules/flake/checks/integration.nix`, used by `runOneWith`, by `checks.safix-integration` and by `checks.safix-generate-envelope`; count and keep the skip log in `checks.safix-integration`.
  `nix-instantiate --parse` and `nixfmt --check` pass on the four changed modules.

## 3. The macOS job

- [x] 3.1 Carry `passthru.suiteTest` on every `runOneWith` check and derive, in the workflow, the checks whose one test the suite skipped; put the skipped tests and the excluded checks in the job summary.
  `actionlint` with `shellcheck` on `PATH` reports nothing for `.github/workflows/check.yml`.
- [x] 3.2 Every `checks.aarch64-darwin` attribute evaluates as it did before.
  `nix-eval-jobs` over a copy of the tree and over `HEAD` reports the same set of attributes, and errors only where `HEAD` does.

## 4. Linux assumptions

- [x] 4.1 `editor.rs` observes the editor's argument vector without `/proc` where there is none.
  On a copy with the `/proc` test pointed at a missing path, the test passed; appending the value to the recorded vector in that branch failed it with `the value was in the editor's argv`.
- [x] 4.2 `harness::descendants` and `harness::process_name` read `/bin/ps` off linux; the `process_delivery` canary scans and session-leading interrupts are linux-only with a non-linux test stating the absence, and `safix-run-canary` and `safix-run-foreground-interrupt` are linux-only checks.
  On a copy with the linux and non-linux branches swapped, `cargo clippy --tests -- --deny warnings` is clean; there `a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption` missed its window, because each `ps` call costs about a second on that machine, so the darwin branch's timing is not observed.
- [x] 4.3 The harness acknowledges disk staging for `rotate` without `--dry-run`, as for the other staging verbs.
  `SAFIX_TEST_DISK_STAGING=1 cargo test -j 2 -p safix --test rotation --test json_output` with `openssl` on `PATH`: 10 and 24 passed, so the inserted flag is read as the flag by `rotate` and kept away from `rotate --dry-run`.

## 5. Descriptors on darwin

- [x] 5.1 The descriptor-isolation test lists `/dev/fd` on every platform and fails when either probe lists no descriptor; the darwin profile allows `file-read*` on `/dev/fd` alone.
  Found on the way: inside bubblewrap `$$` is 2 and `/proc/2/fd` is the host's kthreadd, so the old probe read nothing on linux too.
  `cargo test -j 2 -p safix-core --lib sandbox`: 9 passed, including the profile test asserting the rule and that no other rule names `/dev/fd`.
  `SAFIX_TEST_REQUIRE_SANDBOX=1 cargo test -p safix --test generators one_generator`: passed. Drills: `exec 7</dev/null` in the last probe failed it with `left: "3 "`, `right: "3 7 "`; the glob pointed at a missing directory failed it with `the first probe listed no descriptor at all`; both restored.
  Not observed on darwin; on a Mac, `nix build .#checks.aarch64-darwin.safix-generate-isolation --print-build-logs` observes it.
