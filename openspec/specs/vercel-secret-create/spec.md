# vercel-secret-create Specification

## Purpose

How safix creates a sensitive Vercel environment variable that a project does not have, when it counts one as present, and what it refuses to conclude from an incomplete answer.

## Requirements

### Requirement: A Vercel variable is created only where it is absent

`safix sync vercel` SHALL write only through `POST /v10/projects/{project}/env` with the type `sensitive` and the declared environments and branch, SHALL NOT ask for `upsert`, and SHALL NOT change or delete a variable.

#### Scenario: No request replaces

- **WHEN** a run creates a variable
- **THEN** its requests are one listing of the project and one create without `upsert`

### Requirement: A variable exists where one environment is shared

A variable SHALL count as existing where the project has one of the same name and the same branch, or neither has a branch, and one environment is shared.
It SHALL be refused with `safix::secret_store_name_exists`, naming the command that replaces it, and no create SHALL be sent for it.

#### Scenario: The variable is absent

- **WHEN** a `backup` mapping names `DB` for `production` and `preview` and the project has no `DB`
- **THEN** the project holds a sensitive `DB` for both environments with the value byte for byte
- **AND** its other variables are unchanged

#### Scenario: One environment is taken

- **WHEN** the project has `DB` for `preview` and `development`
- **THEN** a mapping for `production` and `preview` is refused with `safix::secret_store_name_exists`
- **AND** no create is sent

#### Scenario: A branch beside every branch

- **WHEN** the project has `DB` for `preview` without a branch and the mapping names the branch `feature-1`
- **THEN** the variable of the branch is created and the other is unchanged

### Requirement: A refused create is read by its code

A refused create SHALL be read as a variable that exists only where the body's error code is `ENV_CONFLICT` or `ENV_ALREADY_EXISTS`, and as a refused token only on status 401 or the code `forbidden` or `not_authorized`.
Any other refusal SHALL be an error naming the status and the code and not the answer's text, and the run SHALL send no further create.

#### Scenario: Each kind of 403

- **WHEN** a create is answered 403 with `ENV_ALREADY_EXISTS`, with `forbidden` and with an unknown code
- **THEN** the mapping is refused with `safix::secret_store_name_exists`, `safix::secret_store_signed_out` and `safix::secret_store_command_failed` in that order

### Requirement: An incomplete listing judges nothing

A listing that withholds variables, has a further page or does not say whether it is whole SHALL make every mapping of the project unjudgeable, and nothing SHALL be created there.

#### Scenario: Production variables are hidden

- **WHEN** the listing says that one production variable is hidden from the token
- **THEN** `safix audit vercel` does not report the mapping as diverged
- **AND** `safix sync vercel` sends no create

### Requirement: Two mappings of one variable are refused

Two `vercel` mappings that name one variable for a shared environment SHALL be refused at evaluation under a flake and under a declaration file.
A branch SHALL be refused unless `preview` is the one environment, and any mode but `backup` SHALL be refused with the reason.

#### Scenario: Overlapping environments

- **WHEN** one mapping names `DB` for `production` and another names it for `production` and `preview`
- **THEN** the declaration is refused naming both mappings
