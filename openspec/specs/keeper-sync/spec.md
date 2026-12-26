# keeper-sync Specification

## Purpose

How a Keeper record's password is read into a safix entry, and why nothing is written back: Keeper Commander has no private channel for a new password.

## Requirements

### Requirement: Keeper is read into safix and never written

`safix sync keeper` SHALL converge `keeper-to-safix` mappings by reading the record with the mapping's UID, and SHALL refuse every other mode with `safix::manager_mode_refused` before `keeper` is run.
safix SHALL run `keeper` only as `--skip-scan get --format json --legacy -- <uid>`, with standard input closed.

#### Scenario: A record is pulled by its UID

- **WHEN** the vault holds a record whose UID begins with `-` and a mapping names it
- **THEN** safix's entry holds the record's password
- **AND** no value was in an argument vector or an environment variable

#### Scenario: A writing mode reaches a run

- **WHEN** a projection carries a `safix-to-keeper`, `two-way` or `backup` mapping and `safix sync keeper` runs
- **THEN** the run is refused with `safix::manager_mode_refused`
- **AND** `keeper` was not run

### Requirement: Keeper Commander never runs in the repository

safix SHALL run `keeper` with `/` as its working directory, so that no file of a repository is taken for a script of Commander commands or for its configuration.

#### Scenario: safix runs in a repository

- **WHEN** `safix sync keeper` runs from a repository
- **THEN** every `keeper` invocation has the working directory `/`

### Requirement: What Commander prints is the named record's own password

A mapping SHALL be refused with `safix::manager_item_ambiguous` when Commander prints an object other than the record with the mapping's UID, or several, and SHALL be refused when it prints the mask of a password the account may not view.
safix's entry SHALL NOT change in either case.

#### Scenario: The UID is part of another record's title

- **WHEN** no record has the mapping's UID and another record's title contains it
- **THEN** the mapping is refused with `safix::manager_item_ambiguous`

#### Scenario: A masked password

- **WHEN** Commander prints `******` as the record's password
- **THEN** the mapping is refused and safix's entry does not change

### Requirement: The login is the operator's

A run SHALL be refused with `safix::manager_signed_out` before any side is read when Commander has no account configured or its persistent login needs an answer.
safix SHALL NOT run a Commander login or read its configuration.

#### Scenario: A persistent login that needs an answer

- **WHEN** Commander exits zero having printed nothing but that its persistent login is not working
- **THEN** the run is refused with `safix::manager_signed_out`
