## ADDED Requirements

### Requirement: An existing generated credential can name a service

Both resolvers SHALL accept `service` on one random or `command` output.
It SHALL require `verify`, allow `retire`, tools and network access by grant, and affect definitions and signed rules only where present.
A networked command SHALL require `retire` and MAY omit `change` for a token issuer that keeps the old token valid.
Other generators SHALL require `change`.
Rotation SHALL refuse a missing current credential or an identical candidate before mutation.

#### Scenario: Rules change

- **WHEN** only the service network grant changes in a signed project
- **THEN** rotation refuses before running a script until the changed rules are signed

#### Scenario: Ambiguous credential

- **WHEN** a generator with another output declares a service
- **THEN** both resolvers refuse the declaration

### Requirement: Scripts receive private files

On Linux and macOS, with and without Nix, scripts SHALL run in the generator sandbox with network denied unless granted, including loopback.
The command generator MAY read `$old`.
Service scripts SHALL receive `$old` and `$new` as read-once files.
Safix SHALL NOT put the values in arguments, environment variables, disk files or diagnostics.
It SHALL mask both credentials before relaying standard error and keep standard output private.

#### Scenario: A script prints its input

- **WHEN** a service script copies either input to both output streams and exits unsuccessfully
- **THEN** neither value appears on either safix stream

### Requirement: Service changes survive interruptions

Rotation SHALL commit a candidate encrypted for the entry's readers before changing the service.
Named, regenerated and due runs SHALL reuse it, accept approved script corrections and refuse inconsistent readers or storage paths.
Recovery SHALL match all affected paths in HEAD to their before or after digests, ignoring unrelated commits.
Only verified promotion SHALL advance the stamp, definition and delivered value.

#### Scenario: The service accepted the change and the response was lost

- **WHEN** the next run finds that only the pending credential works at a single-credential service
- **THEN** it promotes that same credential without sending a second change

#### Scenario: A commit is refused

- **WHEN** Git refuses the pending commit
- **THEN** the service still accepts the current credential and no change was attempted

#### Scenario: An interrupted promotion in a vault

- **WHEN** the vault commit landed but the declaration repository did not record it
- **THEN** a retry finishes the portable vault pointer without a second service change

### Requirement: Verification decides whether to promote or retire

`verify` SHALL report `old`, `both` or `new` on standard output and exit successfully.
Any other result SHALL refuse advancement.
Rotation SHALL change only on `old` and promote only on `new` without `retire`, or `both` with `retire`.
Only `rotate --retire USER NAME` SHALL authorize retirement after promotion.
Safix SHALL delete the retained credential only on `new` after authorization.

#### Scenario: An uncertain answer

- **WHEN** verification times out after a change
- **THEN** neither value is removed and the refusal names the retry command

#### Scenario: The workstation timer runs during rollout

- **WHEN** a previous credential is retained and the timer runs after the next deadline
- **THEN** it reports the outstanding retirement, neither replacing nor revoking either credential

#### Scenario: A retirement was interrupted

- **WHEN** retirement was authorized and the service now accepts only the new credential
- **THEN** a resumed rotation removes the previous ciphertext from live storage without advancing the stamp or revoking again

### Requirement: People can resolve a stopped rotation

`rotate --abandon USER NAME` SHALL remove only a pending candidate after `verify` reports `old`, leaving the entry and stamp intact.
Refusals SHALL name the state and next command, as SHALL human `list` and `check` output.
Pending changes SHALL fail `check`, normal overlap SHALL NOT.
`--due` SHALL resume pending work but SHALL NOT start a single-password change without `service.unattended = true`.

#### Scenario: A corrected verification script confirms both credentials

- **WHEN** a holder asks to abandon the pending change
- **THEN** rotation reports both, preserves both and names the command to resume

#### Scenario: The timer runs without permission to interrupt clients

- **WHEN** a service without `retire` or `unattended` is due and no candidate exists
- **THEN** the timer names the manual rotation command and does not change the service

### Requirement: Reader changes include the saved credential

`fix` SHALL update both credentials together, committing both in signed projects and leaving both for review where it does not commit.
An open rotation SHALL NOT block work on unrelated entries.

#### Scenario: An operator committed only one rewrap

- **WHEN** rotation resumes
- **THEN** it refuses and names the missing file before contacting the service

### Requirement: Holders can recover the other credential

`get --pending` and `get --previous` SHALL select only the requested phase's encrypted credential, using `get` access logging and reason checks.
Service rotation SHALL verify the companion with the current entry, use opaque vault paths and respect the existing machine-facing logging exclusion.

#### Scenario: A signed candidate was replaced

- **WHEN** a holder requests a pending credential whose bytes differ from the signed record
- **THEN** the command refuses without decrypting it

#### Scenario: Ordinary reads during recovery

- **WHEN** a pending credential exists and a holder runs `get` without a selector
- **THEN** the request returns only the current credential
