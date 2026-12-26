# setec-sync Specification

## Purpose

How the active version of a setec secret is kept in step with a safix entry through the `setec` command, without a value in an argument vector and without deleting a version.

## Requirements

### Requirement: A setec mapping converges the active version of one secret

safix SHALL converge each mapping declared under `flake.safix.setec.mappings` with the active version of the secret it names on the declared server, in the declared mode.
A write SHALL save a new version, make it the active one and read it back, and SHALL NOT delete a version.

#### Scenario: A push onto an existing secret

- **WHEN** the active version differs from safix's value
- **THEN** the new version is active, and the earlier versions are still there

#### Scenario: The server refuses the read

- **WHEN** the caller is not granted the secret
- **THEN** the mapping is refused, and it is not taken for an absent secret

### Requirement: A value reaches setec on standard input

A value SHALL reach `setec` only on standard input, with `--verbatim` so that no byte is trimmed, and SHALL NOT appear in an argument vector or an environment variable.
A declaration whose server is not an `https://` URL SHALL be refused at evaluation.

#### Scenario: Whitespace around a value

- **WHEN** a value begins with spaces and ends with a newline
- **THEN** the secret holds the same bytes
