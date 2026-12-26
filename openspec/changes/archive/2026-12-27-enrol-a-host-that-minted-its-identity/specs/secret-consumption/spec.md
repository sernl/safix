## ADDED Requirements

### Requirement: A host may mint its own identity before it is enrolled

Every scope SHALL accept `safix.identity.generateKey`, which mints the configured `keyFile` where it is absent, never replaces an existing one, and publishes its recipient beside it as `<keyFile>.pub`.
At system scope the generation SHALL run whether or not the module is enabled, before every installation step.
No value SHALL be encrypted to a machine before its real recipient is declared.

#### Scenario: A host with nothing granted mints its identity

- **WHEN** a host declared with no recipient and no grants activates with `generateKey`
- **THEN** its key file exists, and `<keyFile>.pub` holds the recipient of that key

#### Scenario: A grant before enrolment is refused

- **WHEN** a value is granted to a machine whose recipient is null
- **THEN** evaluation refuses, stating that no copy can be encrypted to it
