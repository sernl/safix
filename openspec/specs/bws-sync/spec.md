# bws-sync Specification

## Purpose

How a Bitwarden Secrets Manager secret is read into a safix entry, and why nothing is written back: the client takes a new value only in its argument vector.

## Requirements

### Requirement: Bitwarden Secrets Manager is read into safix and never written

`safix sync bws` SHALL converge `bws-to-safix` mappings by reading the secret with the mapping's key from the mapping's project, and SHALL refuse every other mode with `safix::manager_mode_refused` before `bws` is run.
safix SHALL run `bws` only as `secret list <project> --output json`.

#### Scenario: A secret is pulled by its key

- **WHEN** a project holds a secret with the mapping's key and one no mapping declares
- **THEN** safix's entry holds the declared secret's value
- **AND** the undeclared one is reported and left alone
- **AND** no value was in an argument vector or an environment variable

#### Scenario: A writing mode reaches a run

- **WHEN** a projection carries a `safix-to-bws`, `two-way` or `backup` mapping and `safix sync bws` runs
- **THEN** the run is refused with `safix::manager_mode_refused`
- **AND** `bws` was not run

### Requirement: The access token is the operator's

A run SHALL be refused with `safix::manager_signed_out` before any side is read when `BWS_ACCESS_TOKEN` is unset or empty, or when `bws` says the token is malformed or rejected.
safix SHALL NOT pass the token in an argument vector, print it or store it.
A project the token cannot see SHALL be reported on the mappings that name it and SHALL NOT be reported as a missing session.

#### Scenario: A rejected token

- **WHEN** `bws` answers that the identity service rejected the token
- **THEN** the run is refused with `safix::manager_signed_out`

#### Scenario: A project the token cannot see

- **WHEN** `bws` answers `404 Not Found` for a mapping's project
- **THEN** that mapping is not judged, carrying `bws`'s own words, and safix's entry does not change

### Requirement: A key names one secret

A mapping whose key several secrets of the project share SHALL be refused with `safix::manager_item_ambiguous` and safix's entry SHALL NOT change.

#### Scenario: Two secrets share a key

- **WHEN** two secrets of the project have the key `DB` and a mapping names `DB`
- **THEN** the mapping is refused
