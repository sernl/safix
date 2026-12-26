# aws-secret-sync Specification

## Purpose

How AWS Secrets Manager secrets and Parameter Store parameters are kept in step with safix entries through the AWS CLI the operator authenticated, without a value on a command line, a change landing unseen or a version being deleted.

## Requirements

### Requirement: A value reaches the AWS CLI only as its standard input

`safix sync` SHALL pass a value to `aws` only as `file:///dev/stdin`, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-aws-secrets-manager` mapping names `app/db` and no secret exists by that name
- **THEN** `create-secret --name app/db --secret-string file:///dev/stdin` is run
- **AND** the secret holds the value byte for byte
- **AND** no argument vector the CLI received holds the value

### Requirement: A value the CLI would change is refused before sending

A value holding a carriage return SHALL be refused with `safix::secret_store_value_altered`, and nothing SHALL be sent for it.

#### Scenario: A carriage return

- **WHEN** the safix value is `line\r\nnext`
- **THEN** the mapping is refused naming a carriage return
- **AND** no create or put was run

### Requirement: A create never replaces and a change is rechecked

A create SHALL use the service's create that fails where the name exists, and a name another writer took after this run's read SHALL be refused with `safix::secret_store_moved`, keeping their value.
A change SHALL be preceded by a recheck of the version this run read, and refused with `safix::secret_store_moved` where it moved.

#### Scenario: Another writer creates the name after the read

- **WHEN** the name appears after this run read it as absent
- **THEN** the create is refused by the service
- **AND** the store holds the other writer's value

#### Scenario: Another writer changes the secret after the read

- **WHEN** the secret gains a version after this run read it
- **THEN** the write is refused at the recheck and nothing is written

### Requirement: A write is read back

After a write safix SHALL read the new version by the version id or number the write answered with, and SHALL refuse with `safix::secret_store_write_unverified` where it does not hold the value that was sent.

#### Scenario: The service changed the value

- **WHEN** the new version holds another value than the one sent
- **THEN** the run fails saying so, and the superseded version is kept

### Requirement: A repeated request adds no second write

Every write to Parameter Store SHALL run with `AWS_MAX_ATTEMPTS=1`, because `PutParameter` carries no idempotency token.

#### Scenario: A write to Parameter Store

- **WHEN** safix creates or changes a parameter
- **THEN** the CLI is run with `AWS_MAX_ATTEMPTS=1`

### Requirement: A CLI without credentials is refused before any mapping is read

The run SHALL check the CLI's credentials with `aws sts get-caller-identity` before reading any mapping, and refuse with `safix::secret_store_signed_out` naming `aws login`.

#### Scenario: No credentials

- **WHEN** the CLI has no credentials
- **THEN** the run is refused naming `aws login`
- **AND** the CLI was run once

### Requirement: A name another secret answers to is refused

A Secrets Manager read whose answer names another secret than the one asked SHALL be refused with `safix::secret_store_address_ambiguous`.

#### Scenario: A partial ARN resolves

- **WHEN** `app/db` is answered by the secret `app/db-AbCdEf`
- **THEN** the mapping is refused naming two secrets and nothing is written
