# passbolt-sync Specification

## Purpose

How a Passbolt resource's password is read into a safix entry, and why nothing is written back: the client takes a new password only in its argument vector.

## Requirements

### Requirement: Passbolt is read into safix and never written

`safix sync passbolt` SHALL converge `passbolt-to-safix` mappings by reading the resource with the mapping's id, and SHALL refuse every other mode with `safix::manager_mode_refused` before `passbolt` is run.
safix SHALL run `passbolt` only as `get resource --id <id> --json`, with standard input closed.

#### Scenario: A resource is pulled through the packaged client

- **WHEN** the server holds a resource with the mapping's id and a password of two lines
- **THEN** safix's entry holds both lines
- **AND** a following `safix audit passbolt` finds the two sides agreeing

#### Scenario: A resource that is not there

- **WHEN** the server answers that no resource has the mapping's id
- **THEN** the mapping is refused with `safix::manager_item_absent` and safix's entry does not change

#### Scenario: A writing mode reaches a run

- **WHEN** a projection carries a `safix-to-passbolt`, `two-way` or `backup` mapping and `safix sync passbolt` runs
- **THEN** the run is refused with `safix::manager_mode_refused`
- **AND** `passbolt` was not run

### Requirement: The login is the operator's

A run SHALL be refused with `safix::manager_signed_out` before any side is read when the client cannot log in without asking.
safix SHALL NOT supply, read or store the server address, the key, the passphrase or a second factor.
A server that does not answer SHALL be reported on the mappings and SHALL NOT be reported as a missing login.

#### Scenario: A missing or wrong passphrase

- **WHEN** the client's configuration holds no passphrase, or one the key refuses
- **THEN** the run is refused with `safix::manager_signed_out`

#### Scenario: An unreachable server

- **WHEN** the client reports that the connection was refused
- **THEN** each mapping is not judged, carrying the client's own words

### Requirement: An address is a resource id

A mapping whose `passbolt.id` is not a UUID SHALL be refused at evaluation, because a resource's name can belong to several resources.

#### Scenario: A name is declared

- **WHEN** a mapping declares `passbolt.id = "grafana"`
- **THEN** evaluation refuses the mapping
