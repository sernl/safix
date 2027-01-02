## ADDED Requirements

### Requirement: Report approaching deadlines

Both resolvers SHALL accept a positive `warn` interval on a rotation policy and an `expires` calendar date on an entry.
`check` and `list` SHALL report approaching deadlines without failing a check merely for a warning.
The due plan SHALL include upcoming entries in JSON without rotating them early.

#### Scenario: A week remains

- **WHEN** a policy warns seven days before rotation and six days remain
- **THEN** the entry appears as upcoming and the due run does not change it

#### Scenario: A certificate expires

- **WHEN** an externally issued value reaches its declared date at midnight UTC
- **THEN** the check reports the expired entry and asks for a replacement

### Requirement: Notify an operator of scheduled work

A scheduled run with `notify` SHALL execute the argument vector without a shell on failure or when manual work remains.
It SHALL supply one JSON document on standard input with names, states and next commands but no values.
A failed notification SHALL be reported without changing the original result.

#### Scenario: Notification fails

- **WHEN** the timer finds a due typed entry and the notifier exits unsuccessfully
- **THEN** the timer reports both events and exits successfully

### Requirement: Finish deployment from current state

`rotate --deploy` and `rotate --due --deploy` SHALL resume a rotation, converge its outgoing copies, deploy to standalone consumers starting with one machine, then confirm each installation.
Only `--push` SHALL request a non-forced push to the current upstream.

#### Scenario: An interrupted rollout

- **WHEN** the first installation succeeds but the next machine cannot be reached
- **THEN** safix names the machine and retains the previous credential
- **AND** repeating the command finishes deployment without replacing the promoted credential again

#### Scenario: Wait for managed machines

- **WHEN** an observed managed machine still runs the previous generation before confirmation
- **THEN** the command succeeds, names each machine waiting for a rebuild and asks the operator to rebuild and repeat the command
- **AND** no wait or retirement is authorized until all machines confirm

#### Scenario: Outbound copy fails

- **WHEN** a store refuses a copy and a second credential uses the same machine
- **THEN** safix does not send that machine a bundle containing the unconfirmed change
- **AND** safix continues delivery on independent machines and reports every failure

### Requirement: Account for all consumers before automatic retirement

A holder MUST assert that personal installations and manual reads do not rely on this credential.
Safix SHALL refuse a known personal installation or a machine with neither unit actions nor an explicit promise that readers reopen the file.
Safix SHALL count unit actions on templates and conversions, not just direct installations.

#### Scenario: A derived file has a restart action

- **WHEN** a template using the credential requires a restart and the restart fails
- **THEN** the machine cannot confirm the credential even if its direct installation succeeded

### Requirement: Retirement depends on fresh evidence

Automatic retirement SHALL require a declared delay, at least one installing machine, every current digest, successful unit actions and agreement of all mapped copies.
Safix SHALL wait from the last confirmation and commit the machine names, continuous installation identifiers and digests with the decision.

#### Scenario: The operator clock moves backwards

- **WHEN** the clock reads earlier than the saved confirmation at the start of a run or when checking the delay
- **THEN** safix starts the delay again instead of retiring the previous credential

#### Scenario: A machine is temporarily unreachable

- **WHEN** a confirmed machine cannot be reached
- **THEN** retirement is refused and the machine is named
- **AND** an unchanged continuous installation identifier on retry preserves the waiting period

#### Scenario: No successful installation in this boot

- **WHEN** a confirmed machine misses startup installation or the last attempt fails or is interrupted
- **THEN** safix names the machine and reason without calling the retirement script
- **AND** a later repair requires fresh confirmation and a new waiting period

#### Scenario: A machine rolls back

- **WHEN** one machine returns to an earlier generation after confirming
- **THEN** retirement is refused and the machine is named

## MODIFIED Requirements

### Requirement: Verification decides whether to promote or retire

`verify` SHALL report `old`, `both` or `new` on standard output and exit successfully.
Any other result SHALL refuse advancement.
Rotation SHALL change only on `old` and promote only on `new` without `retire`, or `both` with `retire`.
Only `rotate --retire USER NAME` or a deployment meeting the declared automatic retirement conditions SHALL authorize retirement after promotion.
Safix SHALL delete the retained credential only on `new` after authorization.

#### Scenario: An uncertain answer

- **WHEN** verification times out after a change
- **THEN** neither value is removed and the refusal names the retry command

#### Scenario: The workstation timer runs during rollout

- **WHEN** a previous credential is retained and the timer runs after the next deadline without deployment
- **THEN** it reports the outstanding retirement, neither replacing nor revoking either credential

#### Scenario: A retirement was interrupted

- **WHEN** retirement was authorized and the service now accepts only the new credential
- **THEN** a resumed rotation removes the previous ciphertext from live storage without advancing the stamp or revoking again
