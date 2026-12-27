# secrets-vault Specification Delta

## ADDED Requirements

### Requirement: A commit at the vault root names nothing it wrote

With a vault declared, the message of a commit the runtime makes at the vault root SHALL name no person, entry, mapping, card, source file or audience.
The run's own output SHALL still say what was written.

#### Scenario: A value is set in a vault

- **WHEN** `safix set alice db-password` commits at the vault root
- **THEN** the commit's message holds neither `alice` nor `db-password`

#### Scenario: No vault is declared

- **WHEN** the same command runs with no vault declared
- **THEN** the commit's message names the entry and the person
