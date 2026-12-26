# Proposal

## Why

A fresh clone holds declarations and no values, so the first `safix run` of a scope refuses with `safix::value_missing` and the operator runs `safix set --missing`, which asks for every missing entry of the profile rather than those the run needs, and then runs the command again.
secretspec asks for missing values when a run needs them.

## What Changes

- `safix run --set-missing` asks, at a terminal, for each selected required entry that holds no value and has no generator, exactly as `set --missing` asks and commits, and then starts the command.
  An entry left empty is still missing, and the run then refuses with `safix::value_missing`.
- An entry a generator mints is not asked for; a selection missing one refuses as before, before anything is asked.
- Without a terminal on standard input, `--set-missing` is refused with `safix::missing_needs_terminal` before anything is read.
- Echo is off from the start of the run until the prompts are done, as `set --missing` keeps it, and is restored before the command starts.
- The library gains `set::run_missing_among`, which `set::run_missing` now calls for every missing entry.
- No declaration field is added: a value asked for once and not stored, as secretspec's prompt does, would be a value with no custody, and `prompt` stays refused.

## Impact

- `crates/safix-core/src/set.rs`.
- `crates/safix/src/delivery.rs`, `grammar.rs`, `usage.rs`.
- `docs/reference/cli/reading-values.md`, `docs/guides/process-delivery.md`.
- `crates/safix/tests/process_delivery.rs`.
