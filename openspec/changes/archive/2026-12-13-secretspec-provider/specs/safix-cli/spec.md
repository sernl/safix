# Spec Delta

## MODIFIED Requirements

### Requirement: Retired and reserved verbs are recorded rather than left mysterious

The command's help SHALL state which verbs from the tool this package replaces do not exist here, and why.
Where a word this package's own vocabulary once used is retired outright, the help SHALL say so; where one is reserved for a feature not yet built, the help SHALL say that instead, so a reservation is never mistaken for an oversight.
Where a verb exists but is invoked by a machine rather than by an operator, the help SHALL say that too.

#### Scenario: The recorded absences

- **WHEN** the help text is read
- **THEN** it states that no verb delivers a value to a machine on an ongoing basis, because activation already delivers what it would, and that `run` and `env` deliver to one process or one output the operator names, once per invocation
- **AND** it states that no export verb exists, naming clan's own `export` as the bulk plaintext dump safix's design refuses to build on either side of the boundary
- **AND** it states that `env` is not that verb: it writes no file of its own choosing, prints only the entries a selection names, and refuses a terminal by default

#### Scenario: A reserved absence is told apart from a retired one

- **WHEN** the help text's entry for `import` is read
- **THEN** it describes the verb that ingests values from a plaintext source one entry at a time, encrypted, never replacing a held value
- **AND** it states that `export` stays retired, naming `run` and `env` rather than a file as the inverse of `import`

#### Scenario: `upload` exists under a name clan also uses, with narrower semantics

- **WHEN** the help for `upload` is read
- **THEN** it states that it moves only a machine's own host identity, once, before that machine's first activation
- **AND** states that it is not clan's ongoing vars-delivery verb of the same name, because activation already delivers what this package resolves for a machine that already has its identity
- **AND** it names this package's own `install` verb as what performs that delivery, rather than naming the framework this package no longer depends on

#### Scenario: A machine-facing verb is marked as one

- **WHEN** the help enumerates the verbs
- **THEN** `install` is described as the verb an activation runs rather than one an operator types
- **AND** bare `provider` is described as the verb secretspec runs rather than one an operator types, with its operator subcommands listed beside it
- **AND** no other verb is so described, so the mark means something

## ADDED Requirements

### Requirement: `provider` joins the closed subcommand set

The command SHALL accept `provider` as a subcommand.
Bare `provider` SHALL be the secretspec provider endpoint; `provider register`, `provider allow <directory>` and `provider revoke <directory>` SHALL be its operator subcommands, and any other word after `provider` SHALL be refused naming the three.

#### Scenario: The verb is discoverable

- **WHEN** the help enumerates the verbs
- **THEN** `provider` appears with its forms and one-line meanings

#### Scenario: An unknown provider subcommand

- **WHEN** `safix provider list` runs
- **THEN** the command fails naming `register`, `allow` and `revoke`

### Requirement: The endpoint refuses a terminal

Bare `safix provider` SHALL refuse with `safix::provider_on_terminal` when its standard input is a terminal, stating that secretspec runs it and naming `safix provider register`.

#### Scenario: A person types the verb

- **WHEN** `safix provider` runs with a terminal on standard input
- **THEN** it exits non-zero with `safix::provider_on_terminal`
- **AND** it reads nothing from standard input

### Requirement: `provider register` writes the user claim and refuses to replace another

`safix provider register` SHALL write the user claim naming the path it was invoked through and the environment list the endpoint reads, and SHALL refuse with `safix::provider_claim_conflict`, changing nothing, when a claim naming a different executable or environment exists.

#### Scenario: Registering twice

- **WHEN** `safix provider register` runs twice through the same path
- **THEN** both runs succeed and the claim is unchanged by the second

#### Scenario: A claim for another executable

- **WHEN** the user claim names `/opt/other/bin/safix` and `safix provider register` runs through another path
- **THEN** it fails with `safix::provider_claim_conflict`
- **AND** the existing claim is byte-identical

### Requirement: `provider allow` and `revoke` edit the user's provider roots

`safix provider allow <directory>` SHALL add the canonical root of the repository containing the directory to the user's provider-roots file, and `revoke` SHALL remove it; each SHALL rewrite the file atomically and refuse with `safix::provider_roots_unsafe` when the file or its directory is unsafe.

#### Scenario: Allowing from a subdirectory

- **WHEN** `safix provider allow ./src` runs inside the repository rooted at `/home/alice/app`
- **THEN** the provider-roots file lists `/home/alice/app` exactly once

#### Scenario: An unsafe roots file

- **WHEN** the provider-roots file is world-writable and `safix provider allow .` runs
- **THEN** it fails with `safix::provider_roots_unsafe`
- **AND** the file is unchanged
