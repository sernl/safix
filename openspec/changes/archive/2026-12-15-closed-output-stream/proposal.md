# Proposal

## Why

`safix list | head -1`, once `head` had exited, ended in a panic: the standard library's `print!` family panics when a write fails, so the run printed `thread 'main' panicked … Broken pipe` and exited 101.
`--json` documents and the progress sink ignored the failure instead, so a run whose report nobody could read carried on writing to the repository.

## What Changes

- Every write the command makes to standard output or standard error goes through one place. A write that fails ends the run the way an interrupting signal does: the terminal is put back, the scratch registry is swept, and the run exits 141, the status a shell reports for a process killed by `SIGPIPE`, or 1 when the stream failed for another reason.
- `SIGPIPE` stays ignored. Restoring its default disposition would end the run without the sweep.

## Capabilities

### Modified Capabilities

- `safix-cli`: a run whose output stream is closed ends with status 141 and leaves what an interruption at the same write leaves.

## Impact

- `crates/safix/src/output.rs` and every write in `crates/safix/src/`.
- `crates/safix/tests/closed_stream.rs`.
