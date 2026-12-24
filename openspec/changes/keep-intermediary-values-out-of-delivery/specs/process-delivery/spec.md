## ADDED Requirements

### Requirement: An intermediary value is delivered to nothing

An entry declared `intermediary` SHALL be readable by generators, by `composed` values and by `safix get`, and SHALL NOT be installed by any profile, delivered by `run` or `env`, or served by the secretspec provider.

#### Scenario: A composed value reads an intermediary that is not delivered

- **WHEN** `DB_SALT` is an intermediary and `DATABASE_URL` is composed from it, and `safix run --all` runs
- **THEN** the process receives `DATABASE_URL` and does not receive `DB_SALT`

#### Scenario: Naming an intermediary for delivery is refused

- **WHEN** `safix run --only` names an intermediary
- **THEN** the run is refused with `safix::intermediary_not_delivered` and no process starts

#### Scenario: An intermediary reaching a machine is refused

- **WHEN** a grant puts a machine in an intermediary's audience
- **THEN** evaluation fails naming the entry and the machine
