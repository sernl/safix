## ADDED Requirements

### Requirement: A fragment has no terminal

A generator's script and its validation fragments SHALL run with no controlling terminal and with no descriptor on a terminal.
A fragment's standard output and standard error SHALL be pipes whose contents safix copies to its own standard output and standard error.
A script's standard input SHALL be empty, and a prompt's answer SHALL reach it only as a file under the prompts directory.

#### Scenario: Typed input is out of a fragment's reach

- **WHEN** the operator types at the terminal safix runs in while a fragment runs
- **AND** the fragment reads `/dev/tty`, `/dev/console` and each of its standard descriptors
- **THEN** none of those reads returns a typed byte

#### Scenario: A fragment draws on the screen only through its output

- **WHEN** a fragment writes to `/dev/tty`, to `/dev/console`, to its standard output and to its standard error
- **THEN** what it wrote to its standard output and standard error reaches safix's standard output and standard error
- **AND** nothing it wrote to `/dev/tty` or `/dev/console` reaches the terminal

#### Scenario: An interrupt still ends the fragment

- **WHEN** the operator interrupts a run while a fragment runs
- **THEN** the fragment ends with the run and the run exits with the interrupt's status
