## ADDED Requirements

### Requirement: A run that may ask for a hidden value holds echo off from its start

`set`, `set --missing`, `generate`, `rotate`, `enroll`, and `sync` and `audit` over a target that may ask for a password, SHALL turn the controlling terminal's echo off before anything slow when standard input is a terminal, and SHALL keep it off until the run ends.
Line editing and the signal keys SHALL stay as the operator had them.

#### Scenario: Keys typed while the run evaluates are not shown

- **WHEN** a key is typed at any of those verbs while it evaluates its declarations
- **THEN** the key does not appear on the terminal
- **AND** it is not read as the answer to the prompt that follows

#### Scenario: Every exit path restores the terminal

- **WHEN** the run ends by finishing, by a refusal, by a panic, by `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`, or by its output closing
- **THEN** the terminal's attributes are those it had when the run started

### Requirement: A visible question shows its answer and reads only what follows it

A yes/no confirmation, a `line` prompt and a `multiline` prompt SHALL have the operator's echo for exactly as long as they read, with the held state restored after.
Every question and every first prompt of a value SHALL discard what was typed before it appeared.

#### Scenario: An early return does not answer a confirmation

- **WHEN** a `y` and a return are typed while `generate --regenerate` or `adduser` is still evaluating
- **THEN** the confirmation waits for a key typed after it appeared
- **AND** a return typed then declines

### Requirement: A child reading the terminal gets it as the operator had it

A child the library starts with the terminal as its standard input SHALL run with the operator's terminal attributes, and the held state SHALL be restored once it exits.
A child that sets the terminal modes it needs for its own reads SHALL run under the held state.

#### Scenario: The enrollment hook sees echo

- **WHEN** `enroll` runs its `enrollHook` while holding echo off
- **THEN** the hook reads a terminal with echo on
- **AND** the terminal is held again after it, and restored at the end of the run
