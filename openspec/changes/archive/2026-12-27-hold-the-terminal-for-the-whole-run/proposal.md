# Proposal

## Why

Since 0.6.1 `set` and `set --missing` turn echo off before they evaluate anything, and every hidden prompt discards what was typed before it appeared.
`generate`, `rotate`, `enroll`, and the database password of `sync` and `audit` still turned echo off only at their prompt.
Keys typed while those verbs evaluated were echoed by the terminal and then discarded, so a value typed early reached the screen and its scrollback.
The yes/no confirmations discarded nothing: a `y` and a return typed while `generate --regenerate` or `adduser` was still evaluating answered a question the operator had not yet seen.

## What Changes

- Every verb that may show a hidden prompt holds echo off from the start of the run when standard input is a terminal: `set`, `set --missing`, `generate`, `rotate`, `enroll`, and `sync` and `audit` over a target that may ask for a password.
- A visible prompt (a yes/no confirmation, a `line` or `multiline` prompt) gets the operator's echo back for exactly as long as it reads, and the held state is restored after it.
- Every visible question discards what was typed before it appeared, as the hidden prompts already did, so an early return or `y` answers nothing; `adduser`, `init` and `import --delete` discard the same way without holding anything.
- A child the library starts with the terminal as its standard input, the `enrollHook`, runs with the operator's echo, through a lender the command installs in the new `safix_core::terminal` module; children that set their own modes (`sops`, age plugins, `pinentry`, the card tools on their own pseudo-terminal) run under the hold.
- Every exit path restores the terminal: a return, a refusal, a panic through the guard's drop, and `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` and a closed output through the existing record of what to put back.
- No flag, refusal or finding is added.

## Impact

- `crates/safix/src/tty.rs`, `prompt.rs`, `main.rs`.
- `crates/safix-core/src/terminal.rs`, new and public; `crates/safix-core/src/enroll/mod.rs`.
- `docs/reference/cli.md`, `docs/reference/cli/writing-values.md`, `docs/concepts/threat-model.md`.
- `crates/safix/tests/held_terminal.rs`, new; `crates/safix/tests/harness/mod.rs`, `HeldNix::rearm`.
