# credential-helpers Specification

## Purpose

How safix answers the credential protocols of the AWS CLI, Cargo and Terraform from declared entries, so those tools read a credential when they need it and none is kept in their own files.

## Requirements

### Requirement: credential answers a tool's helper protocol from declared entries

`safix credential aws`, `cargo` and `terraform` SHALL answer AWS's `credential_process`, Cargo's credential provider protocol v1 and Terraform's credentials helper protocol on standard output, from the selected entry delivered under the variable the tool itself reads.
They SHALL decrypt no other entry, SHALL write an access record with the verb `credential` and the protocol as its command before decrypting, and SHALL accept `--reason`.

#### Scenario: AWS reads its key pair

- **WHEN** a scope declares `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` and a required entry holding no value, and `safix credential aws --scope tools` runs
- **THEN** it prints `{"Version":1,…}` with the three values and succeeds, without judging the entry holding no value
- **AND** the access record names the three entries, the verb `credential` and the command `aws`, and no value

#### Scenario: Cargo asks for a registry's token

- **WHEN** Cargo starts `safix --cargo-plugin` and sends a `get` for crates.io with `args` `["--scope","tools"]`
- **THEN** safix answers the hello, then `{"Ok":{"kind":"get","token":…,"cache":"session","operation_independent":true}}` from `CARGO_REGISTRY_TOKEN`
- **AND** a `get` for a registry with no `CARGO_REGISTRIES_<NAME>_TOKEN` is answered `not-found`

#### Scenario: Terraform asks for a host's token

- **WHEN** safix is started through a link named `terraform-credentials-safix` with `--scope tools get app.terraform.io`
- **THEN** it prints `{"token":…}` from `TF_TOKEN_app_terraform_io`, or `{}` for a host with no such entry

### Requirement: credential stores nothing and refuses a terminal

No `credential` protocol SHALL store or remove a value: Cargo's `login` and `logout` SHALL be answered `operation-not-supported`, and Terraform's `store` and `forget` SHALL be refused with `safix::credential_write_refused`.
A standard output that is a terminal SHALL be refused with `safix::credential_to_terminal` before anything is recorded or decrypted.

#### Scenario: A login is declined

- **WHEN** Cargo sends a `login` request carrying a token
- **THEN** safix answers `{"Err":{"kind":"operation-not-supported"}}` and writes nothing

#### Scenario: Terraform's store is refused

- **WHEN** Terraform runs the helper with `store app.terraform.io` and a token on standard input
- **THEN** the input is read through, the run exits 1 with `safix::credential_write_refused`, and nothing is printed

#### Scenario: A terminal is refused

- **WHEN** `safix credential aws --scope tools` runs with a terminal on standard output
- **THEN** it is refused with `safix::credential_to_terminal` and no access is recorded
