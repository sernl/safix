# fly-secret-create Specification

## Purpose

How a safix value is placed in a Fly.io app's secrets under a name that is absent, given that the service never returns a stored value and so can be neither compared nor safely replaced.

## Requirements

### Requirement: A Fly secret is created only where the name is absent

`safix sync fly` SHALL write a Fly.io app secret only through the Machines API's `POST /v1/apps/{app}/secrets/{name}/create`, and SHALL NOT replace or delete a secret.
A name the app has SHALL be refused with `safix::secret_store_name_exists`, naming the command that replaces it, and no create SHALL be sent for it.

#### Scenario: The name is absent

- **WHEN** a `backup` mapping names `DB` in the app `web` and the app has no secret by that name
- **THEN** the app holds `DB` with the value byte for byte
- **AND** its other secrets are unchanged

#### Scenario: Another writer creates the name after the listing

- **WHEN** `DB` appears after this run listed the app's names
- **THEN** Fly answers the create with 409 and the mapping is refused with `safix::secret_store_name_exists`
- **AND** the app holds the other writer's value

### Requirement: Only a conflict is read as a name that exists

An answer to a create other than 201 and 409 SHALL be refused by its status, without the text of the answer, and the run SHALL send no further create.

#### Scenario: Fly refuses a create for another reason

- **WHEN** the first of two creates is answered with 422
- **THEN** that mapping is refused naming the status and not the value
- **AND** no create is sent for the second mapping

### Requirement: A mode that needs a stored value is refused

A `fly` mapping whose mode is `safix-to-fly`, `fly-to-safix` or `two-way` SHALL be refused at evaluation with the reason, and SHALL be refused with `safix::store_mode_refused` before any command runs.

#### Scenario: A push is declared

- **WHEN** a mapping declares `safix-to-fly`
- **THEN** `checks.safix-fly-refusals` fails saying that Fly never returns a stored value
- **AND** `safix sync fly` is refused without running curl

### Requirement: An audit claims no agreement it cannot see

`safix audit fly` SHALL report a declared name from the app's list of names, as diverged where it is absent and as unjudgeable where it exists, and SHALL NOT report a secret that exists as agreeing.

#### Scenario: The app holds the same value

- **WHEN** the app has a secret by the mapped name
- **THEN** the mapping is unjudgeable, saying that safix cannot compare it
- **AND** nothing is written

### Requirement: The value and the token stay off the command line

The value SHALL reach curl only in the request body of the configuration it reads on standard input.
The token SHALL be imported by curl from `FLY_API_TOKEN`; safix SHALL NOT read it or place it in an argument vector, a configuration line or a message.
A curl older than 8.3.0 SHALL be refused with `safix::secret_store_client_too_old` before it is given a request.

#### Scenario: A create

- **WHEN** a secret is created
- **THEN** every request's argument vector is `--disable --config -`
- **AND** no argument, environment variable or other configuration line holds the value

#### Scenario: An older curl

- **WHEN** curl says it is 8.2.1
- **THEN** the run is refused naming 8.3.0 and no request is made

### Requirement: A run without an accepted token is refused before any mapping is read

A run SHALL be refused with `safix::secret_store_signed_out`, naming `fly tokens create deploy`, where `FLY_API_TOKEN` is not set or Fly answers a listing with 401.

#### Scenario: No token

- **WHEN** `FLY_API_TOKEN` is not set
- **THEN** the run is refused naming the command
- **AND** no request reaches Fly

### Requirement: A value Fly could not hand over whole is refused before sending

An empty value, a value that is not UTF-8 and a value holding a NUL byte SHALL be refused, and nothing SHALL be sent for it.

#### Scenario: A NUL byte

- **WHEN** the safix value holds a NUL byte
- **THEN** the mapping is refused naming the NUL byte
- **AND** no create is sent
