# behavioural-suite Specification Delta

## ADDED Requirements

### Requirement: The stand-in's vault projections are held to the modules' own

The projections the integration harness hands the command with a vault declared SHALL be compared with the ones the published modules evaluate to over the same fleet, and a difference in a document name, key, public output, record, audience, governed file or creation rule SHALL fail the suite or a flake check.

#### Scenario: One side of a projection moves alone

- **WHEN** the modules name a vault document in one projection otherwise than the committed evaluation does
- **THEN** `safix-vault-fixtures` fails
- **AND** when the harness does, the test comparing it with that evaluation fails

### Requirement: The life of a vault runs over evaluated projections

A flake check SHALL run the packaged command over two git repositories whose every projection is evaluated from the published modules, through a vault's first value, a move into it, writing, generating, listing, migrating, a changed recipient reported and repaired, an enrollment, a rotation, delivery to a process, an installation of its manifest, and a move out of it.

#### Scenario: A projection is keyed by a name no other projection uses

- **WHEN** `audiences` is keyed by readable names while a vault is declared
- **THEN** `safix-vault-lifecycle` fails
