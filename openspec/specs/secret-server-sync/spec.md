# secret-server-sync Specification

## Purpose

How the keys of OpenBao and HashiCorp Vault secrets are kept in step with safix entries under the server's own check-and-set, so a write never lands on a change it did not see and no version is deleted.

## Requirements

### Requirement: A value reaches a secret server only on standard input

`safix sync` SHALL send a value to `bao` or `vault` only on the client's standard input, as `<key>=-`, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-openbao` mapping names `apps/db#password` and no secret exists at `apps/db`
- **THEN** the client is run with `kv put -cas=0` and `password=-`
- **AND** the secret holds the value byte for byte
- **AND** no argument vector or environment the client received holds the value

### Requirement: A write lands only on the version this run read

Every write to a KV version 2 secret SHALL carry `-cas` with the version this run's read observed, or `0` where no secret existed, and a refused check-and-set SHALL be reported as `safix::secret_store_moved` with the other writer's secret kept.

#### Scenario: Another writer changes the secret between the read and the write

- **WHEN** the secret gains a version after this run read it
- **THEN** the write is refused with `safix::secret_store_moved`
- **AND** the secret holds the other writer's version

#### Scenario: A change keeps the secret's other keys

- **WHEN** a mapping changes `password` in a secret that also holds `user`
- **THEN** the change is a `kv patch` on top of the version read
- **AND** `user` is unchanged

### Requirement: A server that cannot be trusted to answer is refused before any mapping is read

The run SHALL check that the client is authenticated and the server unsealed before reading any mapping, SHALL refuse a client holding no token the server accepts with `safix::secret_store_signed_out` naming `<client> login`, and SHALL refuse a sealed server with `safix::secret_store_sealed` naming `<client> operator unseal`.
safix SHALL NOT run a login or an unseal.

#### Scenario: A signed-out client

- **WHEN** the server refuses the client's token
- **THEN** the run is refused naming `bao login`
- **AND** the client was run once, for the token lookup

#### Scenario: A sealed server

- **WHEN** the server is sealed
- **THEN** the run is refused naming `bao operator unseal`

### Requirement: An address or a store safix cannot write exactly is refused

An address that splits into a path and a key more than one way SHALL be refused with `safix::secret_store_address_ambiguous` without reading either reading, and a mount answering as a KV version 1 engine SHALL be refused without writing.

#### Scenario: An address with a second separator

- **WHEN** a mapping names the path `apps#db` and the key `password`
- **THEN** the mapping is refused naming two secrets
- **AND** nothing is read or written for it

#### Scenario: A KV version 1 mount

- **WHEN** the mount answers without a version
- **THEN** the mapping is refused and nothing is written

### Requirement: No mode deletes a secret or a version

No mode SHALL run `kv delete`, `kv destroy`, `kv metadata delete` or `kv rollback`.

#### Scenario: A backup meets a differing secret

- **WHEN** a `backup` mapping finds a secret holding a different value
- **THEN** nothing is written
- **AND** the secret holds its own value

### Requirement: A write is read back

After a write safix SHALL read the version the server answered with by its number, and SHALL refuse with `safix::secret_store_write_unverified` where it does not hold the value that was sent under the mapped key.

#### Scenario: The server changed the value

- **WHEN** the new version holds another value than the one sent
- **THEN** the run fails saying so
- **AND** a two-way mapping remembers no agreement for it
