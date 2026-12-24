# Tasks

## 1. The hold

- [x] 1.1 Replace `tty::hush` with a process-wide hold that visible prompts and children release from, counting nested releases, and take it in `set`, `set --missing`, `generate`, `rotate`, `enroll`, `sync` and `audit` before the workspace is loaded.
- [x] 1.2 Give every visible prompt the operator's attributes with `TCSAFLUSH` for the length of its read, and discard pending input before a confirmation on a terminal standard input.
- [x] 1.3 Add `safix_core::terminal` with a `Lender` the command installs, and lend the terminal to the `enrollHook`.

## 2. Tests and drills

- [x] 2.1 Drive `generate`, `rotate`, `enroll`, `sync`, `audit` and `adduser` on a pseudo-terminal held at their first evaluation: early keys absent from the screen and not read as an answer, echo restored after an interrupt while evaluating and at a prompt, an early return not answering a confirmation, and the hook seeing echo.
  Verify `cargo test -j 2 -p safix --locked --test held_terminal --test value_source`.
  Done: 16 passed in `held_terminal`.
- [x] 2.2 Drill each claim by removing the mechanism it rests on and observing the named test turn red.
  Done: removing the hold from `generate`, `rotate`, `enroll`, `sync` or `audit` turned that verb's early-key test red; making `tty::show` lend without `TCSAFLUSH` turned the regeneration-confirmation test red; removing the flush before the scaffold question turned the `adduser` test red; removing the lend turned the hook test red. Each restored by undoing the one edit.

## 3. Documentation

- [x] 3.1 State the behaviour in `docs/reference/cli.md` (What a run does to the terminal), `docs/reference/cli/writing-values.md` and `docs/concepts/threat-model.md`.
- [x] 3.2 Verify `openspec validate hold-the-terminal-for-the-whole-run --strict`.
