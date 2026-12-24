# Tasks

## 1. The prompt

- [x] 1.1 Ask for the selected entries `run`'s plan reports missing through the `set --missing` flow, filtered to them, and plan again.
  Verify `cargo test -j 2 -p safix --locked --test process_delivery -- set_missing`.
  Done: passed; at a terminal the run asked for `api_token` alone, not for an unselected missing entry, committed it as `set` commits, and started the command with both values.
- [x] 1.2 Refuse `--set-missing` without a terminal before anything is read.
  Verify the same run.

## 2. Documentation and checks

- [x] 2.1 State `--set-missing` in `safix run -h` and the `run` reference.
- [x] 2.2 Verify `openspec validate prompt-for-missing-values-in-run --strict`.
