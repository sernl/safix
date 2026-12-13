# Proposal

## Why

In bash, zsh and fish, Ctrl-C during a Tab that is waiting on a slow `nix eval` ends the evaluation and gives the line back; `crates/safix/tests/completion_shells.rs` holds that for all three.
nushell was never observed.
Driven on a pseudo-terminal, nushell 0.116.1 with the script loaded from its autoload directory held the line for the whole of a thirty-second evaluation after Ctrl-C, and the evaluation ran to its end: nushell reads the keyboard itself while a completer runs, so the keystroke reaches no process.
A flake whose first evaluation fetches inputs can take minutes, and in nushell nothing short of closing the terminal or killing the process from elsewhere ends it.

## What Changes

- `safix completions --candidates` reads `SAFIX_COMPLETION_DEADLINE`, a whole number of seconds above zero; with it set, an evaluation still running when that time has passed since the run began is killed, and the run offers nothing for the names it needed.
  Unset, empty, zero or not a number, there is no deadline, as today.
  The evaluation stays in the caller's process group, so Ctrl-C in bash, zsh and fish still ends it as before.
- The nushell script runs the candidate command with `SAFIX_COMPLETION_DEADLINE` set to the operator's value, or ten seconds when the operator set none.
  The bash, zsh and fish scripts set nothing.
- `docs/reference/cli/tooling.md` states what Ctrl-C does during a completion in each shell, and the deadline; `docs/reference/environment.md` gains the variable.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `safix-cli`: a completion's evaluation can be bounded, and the nushell script bounds it.

## Impact

`crates/safix-core/src/nix.rs` gains an optional deadline on an evaluation; `crates/safix/src/complete/names.rs` sets it from the variable; `crates/safix/src/complete/safix.nu` sets the variable.
No other verb sets a deadline, and no refusal code is added: a killed evaluation is the existing `NixEvalFailed` with a timed-out cause, which a completion never shows.
