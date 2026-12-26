# doppler-secret-sync Specification

## Purpose

How the secrets of one Doppler config are kept in step with safix entries as stored text, without a value on a command line or a reference being expanded.

## Requirements

### Requirement: A value reaches the Doppler client only on standard input

`safix sync` SHALL send a value to `doppler` only on the client's standard input, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-doppler` mapping names `DB_PASSWORD` and the safix value holds several lines and a final newline
- **THEN** `doppler secrets set DB_PASSWORD` is run with the value on standard input
- **AND** the config holds the value byte for byte
- **AND** no argument vector or environment the client received holds the value

### Requirement: A value the client would change is refused before sending

A value holding a carriage return at the end of a line, or a line longer than 65535 bytes, SHALL be refused with `safix::secret_store_value_altered`, and nothing SHALL be sent for it.

#### Scenario: A carriage return before a newline

- **WHEN** the safix value is `line\r\nnext`
- **THEN** the mapping is refused naming a carriage return
- **AND** no `secrets set` was run

### Requirement: Values are compared as stored text

A read SHALL take the secret's raw value, and SHALL NOT take a value with references expanded.
A secret whose visibility keeps its value from the client SHALL be refused, and SHALL NOT be written.

#### Scenario: A reference is pulled

- **WHEN** a `doppler-to-safix` mapping names a secret stored as `at-${HOST}`
- **THEN** safix holds `at-${HOST}`

#### Scenario: A restricted secret

- **WHEN** the mapped secret's visibility is restricted
- **THEN** the mapping is refused
- **AND** the config holds the secret unchanged

### Requirement: A run reaches only the declared project and config

Every invocation SHALL name the declared project and config, evaluation SHALL refuse a mapping where either is not declared, and a token that answers about another project or config SHALL be refused before any mapping is read.

#### Scenario: A token of another project

- **WHEN** the client's token answers about a config of another project
- **THEN** the run is refused
- **AND** no secret was read or written

### Requirement: A client without a token is refused before any mapping is read

The run SHALL check the client's token before reading any mapping, and refuse with `safix::secret_store_signed_out` naming `doppler login`.
safix SHALL NOT run a login.

#### Scenario: No token

- **WHEN** the client has no token
- **THEN** the run is refused naming `doppler login`
- **AND** the client was run once

### Requirement: A write is preceded by a second read and verified by a third

A write SHALL be preceded by a read of the secret, and refused with `safix::secret_store_moved` where it differs from this run's first read.
A write SHALL be followed by a read, and refused with `safix::secret_store_write_unverified` where the secret is not the value sent.

#### Scenario: Another writer changes the secret after the read

- **WHEN** the secret changes after this run read it and before the second read
- **THEN** the write is refused with `safix::secret_store_moved`
- **AND** the config holds the other writer's value

#### Scenario: The service stores something else

- **WHEN** the service stores a value other than the one sent
- **THEN** the mapping is refused with `safix::secret_store_write_unverified`

### Requirement: No mode deletes a Doppler secret

No mode SHALL run `doppler secrets delete`.

#### Scenario: A backup meets a differing secret

- **WHEN** a `backup` mapping finds the secret holding a different value
- **THEN** nothing is written
- **AND** the secret holds its own value
