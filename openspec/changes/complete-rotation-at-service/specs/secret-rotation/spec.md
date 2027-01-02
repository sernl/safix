## MODIFIED Requirements

### Requirement: An existing generated credential can name a service

Both resolvers SHALL accept service rotation on random values, commands and typed key pairs.
Scripts SHALL require verify and change except that a network command SHALL require retire and MAY omit change.
Typed services SHALL exclude script fields.
Signed rules and definitions SHALL cover options and authority names, not authority values or shipped code.
Rotation SHALL refuse an identical candidate or a missing current credential without create.

#### Scenario: Rules change

- **WHEN** only the service network grant changes in a signed project
- **THEN** rotation refuses before running a script until the changed rules are signed

#### Scenario: Ambiguous credential

- **WHEN** two outputs of a generator with a service claim the same role
- **THEN** both resolvers refuse the declaration

#### Scenario: A pair awaits verification

- **WHEN** a key pair is prepared
- **THEN** the version 2 record protects both parts and the public file changes only at promotion
- **AND** existing single-part records remain version 1

### Requirement: Scripts receive private files

Scripts SHALL run in the generator sandbox on Linux and macOS with and without Nix, with network by grant only.
Scripts SHALL receive old and new credentials, named further parts and declared authorities as private read-once files, never in arguments, environment values, diagnostics or plaintext disk files.
A first creation SHALL omit the old files.
An authority SHALL be readable, distinct from the credential and free of unfinished rotation.

#### Scenario: A script prints its input

- **WHEN** a script copies any input to both output streams and exits unsuccessfully
- **THEN** none of the input values appears on either safix stream

#### Scenario: An administrator changes password

- **WHEN** an authority value changes
- **THEN** it is available on the next rotation without invalidating the dependent credential

### Requirement: Verification decides whether to promote or retire

Verification SHALL succeed with only `old`, `both`, `new` or, for first issuance, `none`.
After committing, rotation SHALL change only on `old` or create only on `none`.
It SHALL promote only on `new` for creation or replacement, or `both` for overlap.
Only `rotate --retire USER NAME` or deployment meeting the automatic retirement policy SHALL authorize retirement.
Safix SHALL delete a retained credential only on `new` after authorization.

#### Scenario: An uncertain answer

- **WHEN** verification times out after a change
- **THEN** neither value is removed and the refusal names the retry command

#### Scenario: The workstation timer runs during rollout

- **WHEN** a previous credential is retained and the timer runs after the next deadline without deployment
- **THEN** it reports the outstanding retirement, neither replacing nor revoking either credential

#### Scenario: A retirement was interrupted

- **WHEN** retirement was authorized and the service now accepts only the new credential
- **THEN** a resumed rotation removes the previous ciphertext from live storage without advancing the stamp or revoking again

#### Scenario: First reply lost

- **WHEN** verification accepts the committed first candidate on retry
- **THEN** rotation promotes it without repeating creation

## ADDED Requirements

### Requirement: Built-in services need no operator scripts

Safix SHALL support existing PostgreSQL and MariaDB accounts singly or in alternating pairs, requiring certificate verification outside local connections.
Both clients SHALL refuse accounts accepting a random wrong password before preparation and on recovery, and bound statements and lock waits in the database session.
Experimental GitHub deploy key rotation SHALL use a token or App, compare the keys across every page and remove the old key only on retirement.

#### Scenario: Passwords are not checked

- **WHEN** the server accepts an unrelated password after preparation
- **THEN** rotation refuses to promote the candidate and keeps both values

#### Scenario: A role is locked

- **WHEN** an administrator change waits on the role beyond the lock deadline
- **THEN** the statement times out and rotation retains the pending credential for retry

#### Scenario: The key list is unavailable

- **WHEN** a rate limit prevents reading the next page
- **THEN** no key is installed or removed on that evidence

### Requirement: Confirm every credential part without issuing another

A deployment SHALL confirm all installed parts and required consumer actions before automatic retirement.
For machines without a deployment fingerprint, status SHALL distinguish confirmed values, entries awaiting a rebuild and missing evidence without claiming the system configuration is current.
Named rotation SHALL NOT advise repeating a completed service change to check delivery.

#### Scenario: The login still comes from an older generation

- **WHEN** a machine has installed the new password and the previous login name
- **THEN** neither login is retired and the waiting period must start again

#### Scenario: A single password is live before the rebuild

- **WHEN** the database accepts a new password and no retirement is pending
- **THEN** the named rotation directs the operator to rebuild and check deployment status
- **AND** checking the installed values does not change the password again
