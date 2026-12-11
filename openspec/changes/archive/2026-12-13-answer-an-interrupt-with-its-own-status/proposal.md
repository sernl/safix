# Proposal

## Why

A run caught `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` on a handler thread, which swept the scratch registry and exited 130, 143, 129 or 131.
The handler thread learned of a signal through a pipe, on its own schedule.
A keyboard interrupt reaches the whole foreground process group, so when the operator pressed Ctrl-C while `set` was waiting on sops to create a new file, sops died of the same signal.
The run's own thread then found sops failed and could reach its exit first, printing `sops could not create <file>` and exiting 1, before the handler thread ran.

Which of the two answers the operator saw depended on the thread scheduler.
Driving `set` with a group `SIGINT` sent while sops was running, under CPU load, 18 of 40 runs exited 1 with the sops refusal.
This is also why the residue drill for an interrupted value prompt failed intermittently under load: its fixed two-second timer could land while sops was still creating the file.
The working tree was swept on both paths; the exit status and the sentence were wrong.

The same race runs the other way when the signal reaches the run alone, as `SIGTERM` from a supervisor does.
A write checks for an interruption immediately after each sops invocation it waits on, but that check read only what the handler thread had announced.
If sops finished before the handler thread was scheduled, the check found nothing and the run went on towards the rename.
The residue drill for this window hid it behind a half-second pause in its sops shim, which gave the handler thread time to run.

## What Changes

- The signal handler itself records the status of an interrupting signal, as well as waking the handler thread.
- The check a write makes after each subprocess it waits on reads that record too, so a signal that arrived while the subprocess ran is seen before anything is renamed, committed or recorded.
  A signal forwarded to a `safix run` child is the child's and is cleared from the record.
- A run whose own thread ends in a refusal after an interrupting signal was received exits with that signal's status, sweeps the scratch registry, and prints no refusal.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `safix-cli`: an interrupted run ends with the interrupting signal's status, never with a refusal the interruption caused.

## Impact

- `crates/safix/src/abort.rs`, `crates/safix/src/main.rs`, `crates/safix-core/src/scratch.rs`.
- A refusal raised by a run that has received an interrupting signal is not printed, and `--json` emits no refusal document for it, which is what the handler thread's exit already did.
