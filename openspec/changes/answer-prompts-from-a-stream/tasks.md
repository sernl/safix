# Tasks

## 1. The interface

- [x] 1.1 Establish what clan's `--fake-prompts` does at `92018e8e5`: parsed in `clan_cli/vars/generate.py`, read nowhere.
- [x] 1.2 Establish from `prompt.rs` and `generate.rs` where safix reads answers from and in what order.
- [x] 1.3 Document both in `docs/guides/generators.md`.

## 2. Tests

- [x] 2.1 Answer two prompts of different types from one stream.
  Verify `cargo test -j 2 -p safix --locked --test held_terminal -- stream`.
  Done: passed.
- [x] 2.2 Verify `openspec validate answer-prompts-from-a-stream --strict`.
