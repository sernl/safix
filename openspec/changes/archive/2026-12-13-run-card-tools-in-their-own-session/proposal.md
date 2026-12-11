# Proposal

## Why

Enrollment answers the hidden prompts of `ykman` and `age-plugin-yubikey` on a pseudo-terminal it allocates, and it spawned each tool directly, into the run's own session.
`ykman` hides its prompts through Python's `getpass`, which prompts on `/dev/tty` — the terminal controlling the tool's session — whenever that opens, and falls back to its standard streams only when it does not.
For an operator running `safix enroll` from a shell, `/dev/tty` is the operator's own terminal.
That has two consequences:

- The PIN, PUK and management-key prompts never reach the wrapper, so the generated PIN is never delivered.
- The operator's terminal is asked for a PIN safix meant to supply itself, and whatever the operator types becomes the card's credential instead of the generated one.

A second, separate defect: the wrapper opened its own end of the pseudo-terminal without `O_NOCTTY`.
A run that leads its own session and has no controlling terminal — started by `setsid`, a service manager or a CI runner — took the pseudo-terminal as its own controlling terminal, and closing it at the end of the first drive hung the run up.
The run then ended with status 129 between one card drive and the next, after the card's PIN had been changed and before that PIN was kept anywhere.

## What Changes

- Each card tool runs as the leader of a new session whose controlling terminal is the wrapper's pseudo-terminal, so its `/dev/tty` is the wrapper's and never the operator's.
  The `safix` executable leads that session through an internal entry point, `__card-session -- <absolute program> <arguments>`, which starts the session, makes its standard input the controlling terminal and only then executes the tool; it reads no declaration, writes no log, stages nothing and changes no environment.
  The entry point is reached by argument, not by an inherited environment variable, and is absent from help and completion.
- The tool is resolved to an absolute path before the session is led, so the leader searches nothing.
- When no leader is available, or the leader cannot make that session, the tool is not run and the run is refused with `safix::card_session_unavailable`; there is no fallback to the run's own session.
- The wrapper opens its end of the pseudo-terminal with `O_NOCTTY`, so a run that leads its own session no longer takes it as its controlling terminal.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hardware-enrollment`: a card tool prompts only on the wrapper's terminal, and enrollment survives being run as a session leader.

## Impact

- A new refusal code, `safix::card_session_unavailable`.
- `safix_core::enroll::Options` gains `session_leader`, and `safix_core::enroll::pty::answering` takes the leader; a library caller that passes none is refused rather than spawning into its own session.
