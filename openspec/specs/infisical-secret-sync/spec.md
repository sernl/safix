# infisical-secret-sync Specification

## Purpose

How the shared secrets of one Infisical folder are kept in step with safix entries as stored text, with a machine identity's token and never the client's own login.

## Requirements

### Requirement: A value reaches the Infisical client only on standard input

`safix sync` SHALL send a value to `infisical` only on the client's standard input, through `secrets set --file` naming a link to `/dev/stdin`, and SHALL NOT place it in an argument vector, an environment variable or a file.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-infisical` mapping names `DB_PASSWORD` and the safix value holds several lines, quotes and a final newline
- **THEN** the folder holds the value byte for byte
- **AND** no argument vector or environment the client received holds the value
- **AND** the link is removed after the write

### Requirement: A value the server would trim is refused before sending

A value with leading or trailing white space other than one final newline, or with nothing else in it, SHALL be refused with `safix::secret_store_value_altered`, and nothing SHALL be sent for it.

#### Scenario: A trailing space

- **WHEN** the safix value ends in a space
- **THEN** the mapping is refused naming white space
- **AND** no `secrets set` was run

### Requirement: The client is started only with a machine identity's token

A run SHALL be refused with `safix::secret_store_signed_out` before the client is started where neither `INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN` nor `INFISICAL_TOKEN` is set, or where the token is a service token.
A token the instance refuses SHALL be refused the same way before any mapping is read.
safix SHALL NOT run a login.

#### Scenario: No token

- **WHEN** neither variable is set
- **THEN** the run is refused naming `infisical login --method=universal-auth`
- **AND** the client was never run

#### Scenario: An expired token

- **WHEN** the instance answers that the token has expired
- **THEN** the run is refused and no mapping was read

### Requirement: Only the shared secret's stored text is compared

A read SHALL take the shared secret in the declared folder with references unexpanded, SHALL NOT take a personal override or an imported secret, and SHALL refuse a value the instance hides from the identity.

#### Scenario: A personal override exists

- **WHEN** an `infisical-to-safix` mapping names a secret with a personal override
- **THEN** safix holds the shared value

#### Scenario: A hidden value

- **WHEN** the identity may see the secret and not its value
- **THEN** the mapping is refused
- **AND** the folder holds the secret unchanged

### Requirement: An Infisical write is preceded by a second read and verified by a third

A write SHALL be preceded by a read of the secret, and refused with `safix::secret_store_moved` where it differs from this run's first read.
A write SHALL be followed by a read, and refused with `safix::secret_store_write_unverified` where the secret is not the value sent.

#### Scenario: Another writer changes the secret after the read

- **WHEN** the secret changes after this run read it and before the second read
- **THEN** the write is refused with `safix::secret_store_moved`
- **AND** the folder holds the other writer's value

### Requirement: No mode deletes an Infisical secret

No mode SHALL run `infisical secrets delete`.

#### Scenario: A backup meets a differing secret

- **WHEN** a `backup` mapping finds the secret holding a different value
- **THEN** nothing is written
- **AND** the secret holds its own value
