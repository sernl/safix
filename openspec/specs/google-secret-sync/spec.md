# google-secret-sync Specification

## Purpose

How Google Secret Manager secrets are kept in step with safix entries through the client the operator signed in to, without a value on a command line or in the client's log file.

## Requirements

### Requirement: A value reaches gcloud only as its standard input

`safix sync` SHALL pass a value to `gcloud` only through `--data-file=-`, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-google-secret-manager` mapping names `app-db` and no secret exists by that name
- **THEN** `secrets create app-db --data-file=-` is run with the declared project
- **AND** the secret holds the value byte for byte, a carriage return and a trailing newline included

### Requirement: An answer is kept out of the client's log file

Every `gcloud` invocation SHALL ask for a format carrying the `private` attribute.

#### Scenario: A read

- **WHEN** a mapping is read
- **THEN** `versions access` is run with `--format=json[private]`

### Requirement: A target names its project

A `google-secret-manager` target with mappings and no project SHALL be refused at evaluation, and SHALL be refused at run time before the client is run.

#### Scenario: No project

- **WHEN** mappings are declared and `project` is null
- **THEN** evaluation is refused naming `flake.safix.googleSecretManager.project`

### Requirement: A create never replaces and a change is rechecked

A create SHALL use the operation that fails where the name exists, and a change SHALL be preceded by a recheck of the latest version this run read.
Where another writer was first, the mapping SHALL be refused with `safix::secret_store_moved`.

#### Scenario: Another writer creates the name after the read

- **WHEN** the name appears after this run read it as absent
- **THEN** the create is refused by the service and the other writer's value is kept

#### Scenario: Another writer adds a version after the read

- **WHEN** the secret gains a version after this run read it
- **THEN** the write is refused at the recheck and no version is added

#### Scenario: A secret without a version

- **WHEN** the secret exists and holds no version
- **THEN** a version is added and no create is run

### Requirement: A write is read back

After a write safix SHALL read the new version by its number, and SHALL refuse with `safix::secret_store_write_unverified` where it does not hold the value that was sent.

#### Scenario: The store changed the value

- **WHEN** the new version holds other bytes than the ones sent
- **THEN** the run fails saying so, and the superseded version is kept

### Requirement: A client without an account is refused before any mapping is read

The run SHALL check `gcloud auth list` before reading any mapping, and refuse with `safix::secret_store_signed_out` naming `gcloud auth login` where it names no active account, or not the declared one.

#### Scenario: No active account

- **WHEN** `gcloud auth list` answers with an empty list
- **THEN** the run is refused naming `gcloud auth login`
- **AND** the CLI was run once
