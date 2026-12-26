# azure-secret-sync Specification

## Purpose

How Azure Key Vault secrets are kept in step with safix entries through the client the operator signed in to, without a value on a command line or in a log file, and without recovering or purging what someone deleted.

## Requirements

### Requirement: A value reaches az only as its standard input

`safix sync` SHALL pass a value to `az` only as `--file /dev/stdin`, and SHALL NOT place it in an argument vector or an environment variable.

#### Scenario: A push creates a secret

- **WHEN** a `safix-to-azure-key-vault` mapping names `app-db` and no secret exists by that name
- **THEN** `keyvault secret set --name app-db --file /dev/stdin --encoding utf-8` is run with the declared vault
- **AND** the secret holds the value byte for byte, a trailing newline included

### Requirement: A value the CLI would change is refused before sending

A value holding a carriage return SHALL be refused with `safix::secret_store_value_altered` and a value that is not UTF-8 with `safix::secret_store_value_not_text`, and nothing SHALL be sent for either.

#### Scenario: A carriage return

- **WHEN** the safix value is `line\r\nnext`
- **THEN** the mapping is refused naming a carriage return
- **AND** no `keyvault secret set` was run

### Requirement: The CLI runs with UTF-8 pinned and without its log file

Every `az` invocation SHALL run with `PYTHONUTF8=1`, `LC_ALL=C.UTF-8` and `AZURE_LOGGING_ENABLE_LOG_FILE=false`.

#### Scenario: A configuration that enables the log file

- **WHEN** the operator's configuration sets `logging.enable_log_file`
- **THEN** the processes safix runs override it

### Requirement: A declaration names one secret in one vault

A target with mappings and no vault, a name outside letters, digits and hyphens, and two mappings whose names differ only in case SHALL be refused at evaluation.

#### Scenario: Two names in another case

- **WHEN** one mapping names `App-Db` and another `app-db`
- **THEN** evaluation is refused saying both name `app-db`

### Requirement: A write is preceded by a recheck and followed by a read-back

Before a write safix SHALL read the secret's version again and refuse with `safix::secret_store_moved` where it is not the one this run read.
After it safix SHALL read the new version and refuse with `safix::secret_store_write_unverified` where it does not hold the value that was sent.

#### Scenario: Another writer creates the name after the read

- **WHEN** the name appears after this run read it as absent
- **THEN** the write is refused at the recheck and the other writer's value is kept

### Requirement: A deleted secret is neither recovered nor purged

Where the vault refuses a name held by a recoverable deleted secret, safix SHALL relay the refusal and SHALL run neither `recover` nor `purge`.

#### Scenario: A name held by a deleted secret

- **WHEN** the vault answers a set with a recoverable deleted state
- **THEN** the mapping is refused with the vault's words

### Requirement: A signed-out client is refused before any mapping is read

The run SHALL check `az account show` before reading any mapping, and refuse with `safix::secret_store_signed_out` naming `az login`.

#### Scenario: Signed out

- **WHEN** `az` has no account
- **THEN** the run is refused naming `az login`
- **AND** the CLI was run once
