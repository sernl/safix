# Proposal

## Why

A generator script and its validation fragments run code from the declarations and from the tools `runtimeInputs` names, which may have come with a clone.
On Linux the envelope ran them with bubblewrap's `--dev` and without `--new-session`, so a fragment stayed in safix's session and `/dev/tty` opened the operator's terminal.
A fragment's standard output and standard error were inherited, so when safix ran at a terminal they were the terminal itself, opened for reading as well as writing.
bubblewrap's `--dev` also binds the terminal at `/dev/console` when standard output is one; that is read from bubblewrap's source, and the regression test gives the run a pipe for standard output, so it did not observe it.
A regression test reproduced this against the built command at v0.6.1: a fragment read two lines typed at the terminal, one through `/dev/tty` and one through its standard error, and wrote a line to the terminal through `/dev/tty`.
On a kernel older than Linux 6.2, or one whose `dev.tty.legacy_tiocsti` is 1, a fragment sharing the session could also push input into the terminal; the machine the test ran on has the setting at 0, so that was not observed.
Every release through 0.6.1 is affected; before 0.3.0 scripts ran with no sandbox at all.

## What Changes

- The Linux envelope runs a fragment with `--new-session`, so it has no controlling terminal and `/dev/tty` does not open, and with `--die-with-parent`, so a fragment that no longer shares the terminal's process group still ends when an interrupt ends the run.
- A script's and a validation fragment's standard output and standard error are pipes that safix copies to its own standard output and standard error, so no descriptor a fragment holds is a terminal and bubblewrap binds nothing at `/dev/console`.
  Standard input stays empty for a script and the candidate's pipe for a validation fragment; a prompt's answer reaches a script only as a file under `$prompts`.
- On macOS the profile already refuses `/dev/tty`, and the pipes remove the inherited terminal descriptors; no new session is started there, because the crate forbids unsafe code and the standard library's safe `setsid` is unstable.
  Nothing here was observed on macOS.
- The threat model and the generators guide state what a fragment is given, the exposure in 0.6.1 and earlier, and what an operator who ran untrusted generators under those versions does.
- No flag, refusal or finding is added.

## Impact

- `crates/safix-core/src/sandbox.rs`, `generate.rs`.
- `crates/safix/tests/sandbox.rs`, a new regression test.
- `docs/concepts/threat-model.md`, `docs/guides/generators.md`.
