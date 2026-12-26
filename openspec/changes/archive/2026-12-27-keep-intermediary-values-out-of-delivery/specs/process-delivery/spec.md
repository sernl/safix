## ADDED Requirements

### Requirement: An intermediary value is delivered to nothing

An entry declared `intermediary` SHALL be readable by generators, by `composed` values and by `safix get`, and SHALL NOT be installed by any profile, delivered by `run` or `env`, served by the secretspec provider or `safix credential`, or written to a password store or to clan.

#### Scenario: A composed value reads an intermediary that is not delivered

- **WHEN** `DB_SALT` is an intermediary and `DATABASE_URL` is composed from it, and `safix run --all` runs
- **THEN** the process receives `DATABASE_URL` and does not receive `DB_SALT`

#### Scenario: Naming an intermediary for delivery is refused

- **WHEN** `safix run --only` names an intermediary
- **THEN** the run is refused with `safix::intermediary_not_delivered` and no process starts

#### Scenario: An intermediary reaching a machine is refused

- **WHEN** a grant puts a machine in an intermediary's audience
- **THEN** evaluation fails naming the entry and the machine

#### Scenario: A mapping that would write an intermediary to a store is refused

- **WHEN** a store mapping, a clan bridge mapping or a declaration file names an intermediary in a mode other than a pull
- **THEN** evaluation fails naming the mapping and the entry

#### Scenario: A mirror passes over an intermediary

- **WHEN** a mirror's `names` and `scopes` match an intermediary
- **THEN** no mapping is expanded for it

#### Scenario: A credential helper does not answer from an intermediary

- **WHEN** an intermediary's variable is the one a credential helper answers with
- **THEN** a helper selecting every entry answers that it holds none, and one naming the entry is refused with `safix::intermediary_not_delivered`
