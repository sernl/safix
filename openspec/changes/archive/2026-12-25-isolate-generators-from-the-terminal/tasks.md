# Tasks

## 1. The defect

- [x] 1.1 Establish whether a fragment can read what is typed at the operator's terminal and write to it, against the built command at v0.6.1 with a fixture generator.
  Verify `cargo test -j 3 -p safix --locked --test sandbox -- a_fragment_cannot_reach_the_operators_terminal` with `SAFIX_TEST_REQUIRE_SANDBOX=1`, before the fix.
  Done: failed; the fragment read the first typed line through `/dev/tty` and the second through its standard error, and its line written to `/dev/tty` reached the terminal.
  `TIOCSTI` was not tried: the machine has `dev.tty.legacy_tiocsti` at 0.

## 2. The fix

- [x] 2.1 Run the Linux envelope with `--new-session` and `--die-with-parent`.
- [x] 2.2 Give a script and a validation fragment pipes for standard output and standard error, copied to safix's own.
  Verify `cargo test -j 3 -p safix --locked --test sandbox --test generators --test typed_generators --test abort_residue` and `cargo test -j 3 -p safix-core --locked --lib sandbox`.
  Done: 6, 12, 20, 10 and 10 passed, none failed.
  Drill: without `--new-session` the regression test failed with the `/dev/tty` read and write; with the script's output streams inherited and `--new-session` kept it failed with the read through standard error; both restored.

## 3. Documentation and checks

- [x] 3.1 State what a fragment is given, the exposure in 0.6.1 and earlier and the remedy in `docs/concepts/threat-model.md` and `docs/guides/generators.md`.
- [x] 3.2 Verify `openspec validate isolate-generators-from-the-terminal --strict`.
  Done: valid.
- [x] 3.3 Verify `cargo clippy -j 3 -p safix-core -p safix --locked --all-targets -- --deny warnings`.
  Done: no findings.
