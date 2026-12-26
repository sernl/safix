# scaleway-secret-sync Specification

## Purpose

How Scaleway Secret Manager secrets are kept in step with safix entries through the client the operator configured, without a value on a command line and without a read spending a secret that expires once accessed.

## Requirements

### Requirement: A value reaches scw only as its standard input

`safix sync` SHALL pass a value to `scw` only as `data=@/dev/stdin`, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-scaleway-secret-manager` mapping names `db` under `/app` and no secret holds both
- **THEN** a secret is created with that path and name and a version is created with `data=@/dev/stdin`
- **AND** the version holds the value byte for byte

### Requirement: A path and a name name exactly one secret

safix SHALL look the declared path and name up in the declared project and region, and SHALL refuse with `safix::secret_store_address_ambiguous` where more than one secret holds both.

#### Scenario: Two secrets hold them

- **WHEN** two secrets in the project hold the path and the name
- **THEN** the mapping is refused naming two secrets and neither is read

#### Scenario: A second secret appears beside a created one

- **WHEN** the lookup after a create finds two
- **THEN** the mapping is refused and no value is sent to either

### Requirement: A target names its project and region

A `scaleway-secret-manager` target with mappings and no project or no region SHALL be refused at evaluation, and SHALL be refused at run time before the client is run.

#### Scenario: Neither is declared

- **WHEN** mappings are declared and both are null
- **THEN** evaluation is refused naming each

### Requirement: Reading never spends a secret

A secret whose policy, or whose latest version, expires once accessed SHALL be refused without accessing a version.

#### Scenario: A secret that expires once accessed

- **WHEN** the secret's policy sets `expires_once_accessed`
- **THEN** the mapping is refused and no version is accessed

### Requirement: A write is preceded by a recheck and followed by a read-back

Before a write safix SHALL look the secret and its latest revision up again and refuse with `safix::secret_store_moved` where they are not what this run read.
After it safix SHALL read the new revision and refuse with `safix::secret_store_write_unverified` where it does not hold the value that was sent.

#### Scenario: Another writer adds a version after the read

- **WHEN** the secret gains a version after this run read it
- **THEN** the write is refused at the recheck and no version is created

### Requirement: A client without a usable key is refused and its key is not repeated

A client without credentials, or with a key the service or the client rejects, SHALL be refused with `safix::secret_store_signed_out` before any mapping is read, and the refusal SHALL NOT contain the secret key.

#### Scenario: A malformed secret key

- **WHEN** the CLI refuses its configured secret key and quotes it
- **THEN** the run is refused naming `scw login`
- **AND** the refusal does not contain the key
