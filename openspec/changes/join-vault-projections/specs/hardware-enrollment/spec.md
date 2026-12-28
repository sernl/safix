# hardware-enrollment Specification Delta

## ADDED Requirements

### Requirement: An enrollment commits every file its re-wrap wrote

The commit an enrollment makes of the files it re-wrapped SHALL hold the audience record of each raw age file beside the file, at the vault root when a vault is declared.

#### Scenario: A person holding a raw age entry enrolls a key

- **WHEN** `safix enroll` re-encrypts a raw age file to its new audience
- **THEN** the file and its audience record are in one commit
- **AND** neither repository is left with an uncommitted change
