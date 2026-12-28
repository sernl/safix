# gitlab-variable-sync Specification

## Purpose

How safix creates a GitLab CI/CD variable where its key and scope are free, reads one that exists, and why it replaces none.

## Requirements

### Requirement: A GitLab variable is created only where its address is free

`safix sync gitlab` SHALL write a CI/CD variable only by the request that creates one, and SHALL NOT change or delete a variable.
The address SHALL be the project or group, the key and the environment scope.
A variable another writer created after this run looked SHALL be refused with `safix::store_moved`.

#### Scenario: The variable is absent

- **WHEN** a `backup` mapping names a key and scope the project does not have
- **THEN** the variable is created raw, with the value byte for byte and the declared `protected`, `masked` and `hidden`

#### Scenario: The same key in another scope

- **WHEN** the project has the key for `*` and the mapping names `production`
- **THEN** a second variable is created and the first is as it was

#### Scenario: Another writer creates the variable after the read

- **WHEN** GitLab refuses the create because the key is taken
- **THEN** the mapping is refused with `safix::store_moved` and the other writer's value stays

### Requirement: A mode that replaces a GitLab value is refused

A mapping whose mode is `safix-to-gitlab` or `two-way`, and one that pulls a variable declared `hidden`, SHALL be refused at evaluation with the reason and again before any request is made.

#### Scenario: A push is declared

- **WHEN** a mapping declares `safix-to-gitlab`
- **THEN** evaluation fails saying that GitLab replaces a value without a condition and keeps no earlier one
- **AND** `safix sync gitlab` is refused with `safix::store_mode_refused` without running curl

### Requirement: What GitLab created is held to the declaration

A run SHALL compare GitLab's answer to a create with the declaration, SHALL read back every value that is not hidden, and SHALL refuse with `safix::store_write_contested` where either differs.
A value GitLab would not mask SHALL be refused before it is sent for a `masked` or `hidden` mapping.

#### Scenario: GitLab drops the environment scope

- **WHEN** a group without environment scopes answers with the scope `*` for a mapping naming `production`
- **THEN** the mapping is refused with `safix::store_write_contested`, naming the scope the variable has

### Requirement: A hidden variable is never reported to agree

A variable whose value GitLab withholds SHALL be unjudgeable in an audit and SHALL be refused with a write or a pull.

#### Scenario: An audit of a hidden variable

- **WHEN** the variable a run created is hidden
- **THEN** `safix audit gitlab` reports it as unjudgeable and agreeing with nothing

### Requirement: An answer that is not about the variable is not absence

Only GitLab's own message for a missing variable SHALL be read as absence.
A listing that fails on any page SHALL name no variable.

#### Scenario: The token may not read the project

- **WHEN** GitLab answers a read with 403, or with 404 for the project
- **THEN** the mapping is not judged and nothing is written

#### Scenario: A listing breaks off

- **WHEN** the second page of the variables under the prefix fails
- **THEN** the report names no undeclared variable

### Requirement: The GitLab token and value stay off the command line

The value SHALL reach curl only in the request body of the configuration it reads on standard input, and the token SHALL be imported by curl from `GITLAB_TOKEN`.
The instance SHALL be reached over https alone.

#### Scenario: A create

- **WHEN** a variable is created
- **THEN** every request's argument vector is `--disable --config -`

#### Scenario: An instance in the clear

- **WHEN** the declared address begins with `http://`
- **THEN** it is refused at evaluation and before curl runs

### Requirement: An unused target changes no projection

`flake.safix.lib.stores` SHALL carry `gitlab` and `heroku` only where a mapping of theirs is declared, from the Nix options and from the declaration file alike.

#### Scenario: Neither is declared

- **WHEN** a repository declares no mapping of either
- **THEN** its projection has no entry for them
