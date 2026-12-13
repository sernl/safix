# Tasks

## 1. Triage of the first macOS run

- [x] 1.1 Read every failing test's panic from the job log of run 49134702398 and attribute each to one cause.
  77 failures: 25 at the envelope probe or its poisoned cell, 28 picker tests and one access-log test for want of `setsid`, 11 install tests refused `install_runtime_dir_unknown`, 7 at `/bin/ps`, 2 secretspec registrations, 2 gpg-agent starts and 1 archive group (see design D1 to D8).
- [x] 1.2 Find where the 90 minutes went.
  The suite itself ran in under a minute of test time; 31 derived checks each rebuilt the failed suite, about two minutes each, before the job was cancelled (design D9).

## 2. The probe

- [x] 2.1 Replace `bubblewrap_runs` and `sandbox_exec_runs` with `envelope_runs`, which spawns `Envelope::confine(None, false)` through nix over `bash -c :`.
  `cargo test -j 2 -p safix-core --lib`: 791 passed.
  `SAFIX_TEST_REQUIRE_SANDBOX=1 cargo test -j 2 -p safix --no-fail-fast` over the nine targets holding envelope tests: every test passed, so on linux the probe still says yes.
  Observed on the second macOS run (49148972538): no `sandbox_apply` in the log, and 25 distinct tests in `envelope-skips`, every one gated on the envelope.
- [x] 2.2 Keep a failed probe run as the harness's answer.
  Drill: `SAFIX_TEST_UNRESOLVABLE=coreutils cargo test -p safix --test generators` failed all 10 envelope tests with `the envelope probe's run failed for a reason other than the envelope` and the stub's `does not provide attribute 'coreutils'`, and printed no `poisoned`.

## 3. Portability of the suite

- [x] 3.1 Read darwin's process table through `/usr/bin/pgrep`.
  The darwin branches were linted with clippy `--deny warnings` on a copy whose harness had its linux and non-linux `cfg`s exchanged; clean.
  Observed on the second macOS run: `process_delivery` 16 passed and `write_path` 8 passed, and no `/bin/ps` remains in the log; `abort_residue::a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption` did not see its sops in 120 seconds (7.4).
- [x] 3.2 Lead picker and controlling-terminal runs with `safix __card-session --` and run `checks.safix-picker` on every platform.
  On linux `picker` 29 passed, `enrollment` 26 passed and `access_log` 11 passed.
  Observed on the second macOS run: `picker` 29 passed and `access_log` 11 passed.
- [x] 3.3 Give install runs both runtime-directory sources and add `an_installing_run_with_no_runtime_directory_refuses_naming_what_it_asked`.
  `install`: 23 passed.
  Drill: making the linux source return an empty directory turned the new test red with `file_unwritable` in place of `install_runtime_dir_unknown`; restored.
- [x] 3.4 Read the secretspec claim from the platform's directory.
  `secretspec_provider`: 17 passed on linux, and 17 passed on the second macOS run.
- [x] 3.5 Prefer a short root under `/tmp` for disk-staged fixtures.
  On the second macOS run the typed openpgp test passed; the root there was `/tmp/safix-tests-351`, a path through darwin's `/tmp` link, which 7.2 corrects.

## 4. The archive

- [x] 4.1 Stamp `--owner=0 --group=0`.
  `upload`: 20 passed.
  Drill: `--group=350` turned `the_tarball_carries_the_declared_modes_and_root_ownership` red with `-r-------- 0/350`, the line the first macOS run printed; restored.
  Observed on the second macOS run: `upload` 20 passed.

## 5. The macOS job

- [x] 5.1 When the suite fails, leave it and every check whose derivation has it among its requisites out of the build, and fail the job for that first failure in a step after the build.
  The same derivation on x86_64-linux found 264 of 355 checks, including `safix-json-schemas` and `safix-picker`, in about 8 minutes.
  `actionlint` passes on the workflow.
  The second macOS run failed in 40 minutes with no suite rebuilt per check.

## 6. Whole

- [x] 6.1 `cargo clippy -j 2 -p safix-core -p safix --all-targets --locked -- --deny warnings` and `cargo fmt --all -- --check` are clean; `nix-instantiate --parse` and `nixfmt --check` pass on the four changed modules.
- [x] 6.2 `SAFIX_TEST_REQUIRE_SANDBOX=1 cargo test -j 2 -p safix -p safix-core --no-fail-fast` in a shell carrying the suite's backends passed every target but the nine holding envelope tests, whose probe found no `bash` on that shell's `PATH`; with `bash` added those nine passed too.

## 7. Second macOS run

- [x] 7.1 Attribute each of the run's 44 failures.
  32 of them reproduced on linux with the fixtures rooted through a link (`/tmp/safix-link-drill` to `/dev/shm`): `enrollment` 11, `keygen` 4, `migrate` 4 (and a fifth, `a_journal_from_another_plan_is_not_resumed`, that passed on macOS), `vault_migration` 4, `declaration_file`, `identity_custody` and `json_output` 2 each, `delegation` and `init` 1 each, with the refusals the macOS log carried (`Symlinks are not permitted in identity paths`, `Encrypted backup directories must not use symlinks`, `.sops.yaml has no creation rule`).
  Ten more, in `import`, `onboarding`, `stranded_values`, `vault_commit_ordering`, `vault_invariants`, `vault_lock_bump` and `vault_scratch_rules`, failed on macOS with the same refusals or the same `/tmp` against `/private/tmp` mismatch; their red half under the link was not run.
  The other two: `install::a_user_mode_install_mounts_nothing_chowns_nothing_and_restarts_nothing` read group 0, which darwin gave the store from `/private/tmp`'s group, and the keyboard-interrupt test of 3.1.
- [x] 7.2 Root fixtures at the resolved path of whichever directory is chosen.
  With the link drill in place and the root resolved, the nine targets of 7.1 and `import`, `stranded_values`, `vault_commit_ordering`, `vault_invariants`, `vault_lock_bump`, `vault_scratch_rules`, `onboarding`, `install` and `abort_residue` all passed; the drill was then removed.
  On the third macOS run the whole suite passed, `enrollment` 23, `identity_custody` 3 and `install` 23 among it, with 25 distinct tests skipped for want of the envelope and 11 single-test checks left out of the build.
- [x] 7.3 Give the install fixture's runtime directory this process's group.
  Not observable on linux, which gives a new file the process's group; on the third macOS run `install` passed 23.
- [x] 7.4 Find a run's descendants and their names in one `pgrep -l -P` per generation.
  The darwin branch is linted only, by the exchanged-`cfg` copy of 3.1.
- [x] 7.6 Hold the sops creation window open with the shim's `hold` role rather than poll for a sops.
  The third macOS run (49155362330) lost the polled window once and won it once (design D12).
  Drill: a held word no invocation carries failed the test at the harness's deadline naming the window; restored.
  Drill: with both the run's error-path and handler-thread answers to the signal disabled, the test went red with exit 1 against 130 and `sops could not create`; restored.
  Observed on run 49160709344 (workflow `check`, commit `17a7d7b8`), green on x86_64-linux, aarch64-linux and aarch64-darwin: on the macOS runner the whole suite passed with 25 tests skipped by name for want of the envelope, and `safix-abort-residue` and the other checks the job builds from the suite passed.
- [x] 7.5 Drop carriage returns from the output a failure message prints.
  The second macOS run's log showed every line of a pseudo-terminal run empty, because nix keeps only what follows a line's last carriage return.
  Recorded, not observed: that a failure message now shows the terminal's lines in a macOS log is unobserved, because only a failing pseudo-terminal test prints one and no test has failed on the macOS runner since the change; linux's log never lost those lines.
