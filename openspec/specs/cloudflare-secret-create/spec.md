# cloudflare-secret-create Specification

## Purpose

How a safix value is placed in Cloudflare Secrets Store under a name that is absent, given that the service never returns a stored value and so can be neither compared nor safely replaced.

## Requirements

### Requirement: A Secrets Store secret is created only where the name is absent

`safix sync cloudflare` SHALL write to Cloudflare Secrets Store only through `POST /accounts/{account}/secrets_store/stores/{store}/secrets`, with the declared scopes, and SHALL NOT patch or delete a secret.
A name any page of the store's listing holds SHALL be refused with `safix::secret_store_name_exists`, naming the command that replaces it, and no create SHALL be sent for it.

#### Scenario: The name is absent

- **WHEN** a `backup` mapping names `DB` and the store has no secret by that name
- **THEN** the store holds `DB` with the value byte for byte and the scope `workers`
- **AND** its other secrets are unchanged

#### Scenario: The name is on the second page

- **WHEN** the store holds 101 secrets and `DB` is the last
- **THEN** the mapping is refused with `safix::secret_store_name_exists`
- **AND** no create is sent

#### Scenario: Another writer creates the name after the listing

- **WHEN** `DB` appears after this run listed the store
- **THEN** Cloudflare refuses the create and the mapping is refused with `safix::secret_store_name_exists`
- **AND** the store holds the other writer's value

### Requirement: Only the named error is read as a name that exists

A refused create SHALL be read as a name that exists only where an error's message begins with `secret_name_already_exists`.
Any other answer but a success naming the secret SHALL be refused by its status and error codes, without its text, and the run SHALL send no further create.

#### Scenario: Another error with the same status and code

- **WHEN** a create is answered with status 400 and code 1003 and another message
- **THEN** the mapping is refused naming the status and the code and not the value
- **AND** it is not reported as a name that exists

### Requirement: A mode that needs a stored value is refused

A `cloudflare` mapping whose mode is `safix-to-cloudflare`, `cloudflare-to-safix` or `two-way` SHALL be refused at evaluation with the reason, and SHALL be refused with `safix::store_mode_refused` before any command runs.

#### Scenario: A pull is declared

- **WHEN** a mapping declares `cloudflare-to-safix`
- **THEN** `checks.safix-cloudflare-refusals` fails saying that Cloudflare never returns a stored value
- **AND** `safix sync cloudflare` is refused without running curl

### Requirement: An audit claims no agreement it cannot see

`safix audit cloudflare` SHALL report a declared name as diverged where the store's listing lacks it and as unjudgeable where the listing has it, and SHALL NOT report a secret that exists as agreeing.

#### Scenario: The store holds the same value

- **WHEN** the store has a secret by the mapped name
- **THEN** the mapping is unjudgeable, saying that safix cannot compare it
- **AND** nothing is written

### Requirement: The value and the token stay off the command line

The value SHALL reach curl only in the request body of the configuration it reads on standard input, and the token SHALL be imported by curl from `CLOUDFLARE_API_TOKEN` and never read by safix.
A run whose token is missing or refused SHALL be refused with `safix::secret_store_signed_out`, naming the permission a token needs, before any mapping is read.

#### Scenario: A create

- **WHEN** a secret is created
- **THEN** every request's argument vector is `--disable --config -`
- **AND** no argument, environment variable or other configuration line holds the value

#### Scenario: A token Cloudflare refuses

- **WHEN** Cloudflare answers the listing with 401
- **THEN** the run is refused naming the Account Secrets Store Edit permission
- **AND** no create is sent
