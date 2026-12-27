## ADDED Requirements

### Requirement: A pending machine's configuration builds before any value exists

The configuration of a machine declared pending SHALL evaluate and build with every installed path known, whether or not its files exist yet.

#### Scenario: A pending host's configuration builds

- **WHEN** a value nobody has set yet is granted to a pending machine and a service on it reads the installed path
- **THEN** the configuration evaluates and builds with that path

## MODIFIED Requirements

### Requirement: A host may mint its own identity before it is enrolled

Every scope SHALL accept `safix.identity.generateKey`, which mints the configured `keyFile` where it is absent, never replaces an existing one, and publishes its recipient beside it as `<keyFile>.pub`.
At system scope the generation SHALL run whether or not the module is enabled, before every installation step.
No value SHALL be encrypted to a machine before its real recipient is declared.

#### Scenario: A host with nothing granted mints its identity

- **WHEN** a host declared with no recipient and no grants activates with `generateKey`
- **THEN** its key file exists, and `<keyFile>.pub` holds the recipient of that key

#### Scenario: A grant before enrolment is refused

- **WHEN** a value is granted to a machine whose recipient is null and which is not declared pending
- **THEN** evaluation refuses, stating that no copy can be encrypted to it
