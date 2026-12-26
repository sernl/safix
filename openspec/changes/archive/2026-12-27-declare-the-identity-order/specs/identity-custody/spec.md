## ADDED Requirements

### Requirement: Identities are offered one kind at a time in a declared order

A run SHALL offer the identities it finds one kind at a time, each kind to a sops or age child of its own, in the order `SAFIX_IDENTITY_ORDER` names, by default `file`, `plugin`, `ssh`, `pgp`, and SHALL stop at the first child that opens the file.
A kind left out of the order SHALL NOT be offered.
A value that is not a comma-separated list of those kinds, each named at most once, SHALL be refused as `safix::identity_order_invalid` before anything is decrypted.

#### Scenario: A file identity opens the file before a plugin is run

- **GIVEN** an identity file holding a plugin identity ahead of a software identity that opens the file
- **WHEN** `safix get` reads a value from a SOPS file or a raw age file
- **THEN** the value is printed
- **AND** the plugin is never run

#### Scenario: An order naming one kind offers it alone

- **WHEN** `SAFIX_IDENTITY_ORDER=plugin` and the plugin cannot open the file
- **THEN** the plugin is run
- **AND** the read fails and prints nothing

#### Scenario: An invalid order is refused

- **WHEN** `SAFIX_IDENTITY_ORDER` is `file,file`, `file,card` or `file,,ssh`
- **THEN** the run is refused as `safix::identity_order_invalid`, naming what is wrong
- **AND** nothing is written to standard output

#### Scenario: fix re-wraps with a file identity before a plugin is run

- **GIVEN** an identity file holding a plugin identity ahead of a software identity that opens a SOPS file
- **AND** a recipient taken out of that file's audience
- **WHEN** `safix fix --yes` re-wraps the file and replaces its data key, one file at a time or fanned out
- **THEN** it succeeds
- **AND** the plugin is never run

#### Scenario: fix offers the next kind only when no offered identity opened the file

- **WHEN** `SAFIX_IDENTITY_ORDER=plugin` and the plugin cannot open the file `safix fix --yes` re-wraps
- **THEN** the plugin is run
- **AND** `fix` exits with the sops status 128 and says that no identity it offered opens the file, naming what it offered
