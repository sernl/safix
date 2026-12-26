# Proposal

## Why

clan has `--fake-prompts`, described as filling prompt answers for testing; at clan `92018e8e5` the flag is parsed in `clan_cli/vars/generate.py` and read nowhere, and clan's tests answer prompts through a module variable instead.
safix already reads every prompt's answer from standard input when the run has no controlling terminal, and its checks answer prompts that way, but where that applies and in what order a stream answers several prompts was not written down.

## What Changes

- The generators guide states where answers are read from (the terminal whenever the run has one, standard input only without one), the order prompts are asked in, how each type reads from a stream, and how a confirmation is answered.
- No option answers prompts: a flag that invented answers would store a value nobody chose, and safix stores what it reads.

## Impact

- `docs/guides/generators.md`, `docs/reference/declarations.md`.
- `crates/safix/tests/held_terminal.rs`, the stream case for two prompts in one stream.
