# process-delivery delta

## ADDED Requirements

### Requirement: A value safix does not hold is read from the stores its entry names

When a selected entry, or one a selected value is composed or extracted from, holds no value in safix and declares `fallback`, `run`, `env` and `get` SHALL read it from the stores named, in order, each at the address its mapping declares.
A value safix holds SHALL win, and no store SHALL be opened for it.
A store SHALL be opened only when an entry reaches it, and once per run.

#### Scenario: safix holds the value

- **WHEN** an entry declaring `fallback = ["openbao"]` holds a value in safix and is delivered
- **THEN** safix's value is delivered and no store client is started

#### Scenario: Two entries rest on one store

- **WHEN** two selected entries are read from openbao
- **THEN** its session is checked once

### Requirement: A server only the repository names is not contacted

Before a store is opened, `run`, `env` and `get` SHALL compare each server address the declarations give a store they may ask with the one the store client's own environment variable names.
They SHALL ignore the case of scheme and host, the scheme's default port and a closing slash.
Where the variable is unset or differs, the run SHALL be refused with `safix::fallback_server_unconfirmed` before any client is started, and no flag SHALL waive it.

#### Scenario: The operator names no server

- **WHEN** `[openbao] address = "https://bao.example.com"` is declared, an entry resting on openbao is selected and neither `BAO_ADDR` nor `VAULT_ADDR` is set
- **THEN** the run is refused with `safix::fallback_server_unconfirmed`, naming the address, `BAO_ADDR` and `safix sync`, and no process of any store is started

#### Scenario: The operator names another server

- **WHEN** `VAULT_ADDR` names a server other than the one declared for hashicorp-vault
- **THEN** the run is refused alike, and neither server is contacted

#### Scenario: The operator names the same server

- **WHEN** `BAO_ADDR` is `HTTPS://Bao.Example.com:443/` and the declared address is `https://bao.example.com`
- **THEN** the declared address is asked

#### Scenario: A later store in the list

- **WHEN** `fallback = ["1password", "openbao"]` and openbao's declared address is not confirmed
- **THEN** the run is refused before 1Password is asked

#### Scenario: A deliberate sync

- **WHEN** `safix sync openbao` runs with no variable set
- **THEN** the declared address is reached as before

### Requirement: A client is not configured by the repository

`run`, `env` and `get` SHALL refuse with `safix::fallback_config_in_repository`, before any client is started, a store whose client's configuration variable or local configuration leads into the repository or its vault.
A declared setting that becomes part of a vendor's host name and is not letters, digits and hyphens, and a setting beginning with `-`, SHALL be refused alike with `safix::store_declaration_unreadable`.

#### Scenario: A kubeconfig in the clone

- **WHEN** `KUBECONFIG` names a file in the repository, by a relative path, an absolute one or a link, and an entry rests on kubernetes
- **THEN** the run is refused and kubectl is not started

### Requirement: Only "no such item" moves a delivery to the next store

The next store SHALL be asked only when the one before it answers that the item does not exist.
A store that is signed out, locked, unreachable, denies the read, finds several items, answers what safix cannot read, or holds the item without a value SHALL end the run with a refusal, and no later store SHALL be asked.

#### Scenario: The first store has no such item

- **WHEN** `fallback = ["openbao", "1password"]`, openbao answers that the path does not exist and 1Password holds the item
- **THEN** 1Password's value is delivered

#### Scenario: The first store is signed out

- **WHEN** openbao refuses the operator's token
- **THEN** the run ends with openbao's own refusal, 1Password is not started, and no command is started

#### Scenario: The item is there without a value

- **WHEN** the item exists in openbao and is empty
- **THEN** the run is refused with `safix::fallback_empty`, naming the entry, the store and the address, and 1Password is not asked

#### Scenario: No store holds it

- **WHEN** every store named answers that the item does not exist and the entry is required
- **THEN** the run is refused with `safix::value_missing`, naming each store and the address it was asked for

#### Scenario: An optional entry and a default

- **WHEN** no store holds an optional entry, or one declaring a `default`
- **THEN** the first is left out and the default of the second is delivered

### Requirement: A value read from a store is announced, delivered and not kept

Standard error SHALL name the entry and each store that answered for it, with the address, and SHALL NOT show the value.
Encoding, extraction, composition, file delivery and masking SHALL treat the value as they treat a stored one, byte for byte as the store holds it.
safix SHALL NOT write the value into the repository, cache it, commit it, or write to the store, and SHALL leave a two-way mapping's record of the last agreement as it was.

#### Scenario: The answer is named

- **WHEN** 1Password answers for `api_token`
- **THEN** standard error names `api_token`, `1password` and the item's address

#### Scenario: Nothing is stored

- **WHEN** a run delivered a value from a store
- **THEN** the repository's status and its head are what they were, and the store recorded no write

### Requirement: `--no-fallback` reads no store

`run`, `env` and `get` SHALL accept `--no-fallback`, under which an entry safix holds no value for is judged as if it declared no `fallback`.

#### Scenario: A required entry

- **WHEN** `safix run --all --no-fallback -- <command>` selects a required entry that rests on a fallback
- **THEN** it is refused with `safix::value_missing` and no store client is started

### Requirement: The stores are asked before the operator

Where an entry that rests on a fallback is also declared `prompt = true`, or is selected under `--set-missing` or `--ask-missing`, `run` SHALL ask its stores first and the operator only when each has said that it holds no such item.
A store that cannot answer SHALL end the run and SHALL NOT lead to a question.
`env` and `get` SHALL NOT put the question.

#### Scenario: A store holds a prompted entry

- **WHEN** `token` is declared `prompt = true` and `fallback = ["openbao"]`, and openbao holds it
- **THEN** the run delivers openbao's value with no terminal, and commits nothing

#### Scenario: No store holds it

- **WHEN** openbao answers that the item does not exist
- **THEN** the run asks for `token`, and stores the answer unless `--ask-missing` is given

#### Scenario: The store is sealed

- **WHEN** openbao cannot answer
- **THEN** the run ends with its refusal and nothing is asked for

### Requirement: What cannot change is refused before a store is asked

`run` and `env` SHALL refuse a selected required entry that holds no value, names no store and is not to be asked for before any store is opened, and SHALL judge presence groups once the stores have answered.

#### Scenario: Another entry is missing

- **WHEN** `other` holds no value and declares no `fallback`, beside `api_token` that declares one
- **THEN** the run is refused naming `other`, and no store client is started

#### Scenario: A presence group

- **WHEN** an `exactly_one` group holds one member stored in safix and one a store answers for
- **THEN** the run is refused with `safix::presence_violated`

#### Scenario: Only what no store holds is typed

- **WHEN** `run --set-missing` selects `api_token`, which openbao holds, and `other`, which nothing holds
- **THEN** `other` alone is asked for and committed, and `api_token` is delivered and not stored
