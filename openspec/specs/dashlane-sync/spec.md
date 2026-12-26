# dashlane-sync Specification

## Purpose

How a Dashlane credential is read into a safix entry, and why nothing is written back: the client has no command that creates or changes one.

## Requirements

### Requirement: Dashlane is read into safix and never written

`safix sync dashlane` SHALL converge `dashlane-to-safix` mappings by reading the credential with the mapping's exact title, and SHALL refuse every other mode with `safix::manager_mode_refused` before `dcli` is run.
safix SHALL run `dcli` only as `status`, `sync` and `password --output json`.

#### Scenario: A credential is pulled by its exact title

- **WHEN** the vault holds credentials titled `grafana` and `grafana-old` and a mapping names `grafana`
- **THEN** safix's entry holds the password of `grafana`
- **AND** no lingering credential is reported

#### Scenario: A writing mode reaches a run

- **WHEN** a projection carries a `safix-to-dashlane`, `two-way` or `backup` mapping and `safix sync dashlane` runs
- **THEN** the run is refused with `safix::manager_mode_refused`
- **AND** `dcli` was not run

### Requirement: A signed-out or locked vault is refused before any side is read

A run SHALL be refused with `safix::manager_signed_out` when `dcli status` does not report `Logged in: Yes` and `Locked: No`, and with `safix::manager_refresh_failed` when `dcli sync` fails, before any credential is read.

#### Scenario: A locked vault

- **WHEN** `dcli status` reports `Locked: Yes`
- **THEN** the run is refused naming `dcli configure save-master-password true`

### Requirement: A title names one credential

A mapping whose title two credentials hold exactly SHALL be refused with `safix::manager_item_ambiguous` and safix's entry SHALL NOT change.

#### Scenario: Two credentials share a title

- **WHEN** two credentials are titled `grafana` and a mapping names `grafana`
- **THEN** the mapping is refused
