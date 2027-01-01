# secret-rotation Specification

## Purpose

How long a value may live: named rotation policies, the deadline every opted-in entry carries, the finding that reports a value past it, the verb that re-mints a generator-backed value, and the workstation timer that runs that verb unattended.

## Requirements

### Requirement: A rotation policy is declared once and referenced by name

The declarations SHALL carry a set of named rotation policies, each with an interval written as a whole number of days, weeks or hours. An entry SHALL opt in by naming one policy. The policy SHALL be carried on every resolved placement so the runtime never derives a deadline from anything but the declarations and the value's own timestamp.

#### Scenario: One policy governs many entries
- **WHEN** three entries name the policy `quarterly` and its interval changes from ninety days to sixty
- **THEN** all three deadlines move on the next evaluation without any entry being edited

### Requirement: An undefined policy or a malformed interval fails evaluation

Naming a policy the declarations do not define, or an interval that is not a positive whole number of days, weeks or hours, SHALL fail evaluation naming the entry or the policy.

#### Scenario: An undefined policy is refused
- **WHEN** an entry names a policy the declarations do not define
- **THEN** evaluation fails naming the entry and the policy

#### Scenario: A malformed interval is refused
- **WHEN** a policy's interval is `90` or `1.5d` or `0d`
- **THEN** evaluation fails naming the policy and the accepted forms

### Requirement: Every opted-in entry has a deadline, shown wherever the entry is listed

An entry's deadline SHALL be the timestamp of its last write plus its policy's interval. An opted-in entry with no timestamp record SHALL be due. `safix list` SHALL show the remaining time or `due` in a column of its own; the picker SHALL show the same column, SHALL recompute it every frame so the countdown ticks while the picker is open, and SHALL tint a due row distinctly. An entry with no policy SHALL show the absent marker.

#### Scenario: The list shows time remaining
- **WHEN** an entry rotated ten days ago names a thirty-day policy
- **THEN** `list` shows twenty days remaining for it
- **AND** an entry with no policy shows the absent marker

#### Scenario: The picker counts down
- **WHEN** the picker stays open across a second boundary
- **THEN** the remaining-time cell of an opted-in entry changes without any key being pressed

#### Scenario: A due row is marked
- **WHEN** an entry's deadline has passed
- **THEN** its cell reads `due` and its row carries the due tint in the picker

#### Scenario: A value with no record is due
- **WHEN** an opted-in entry has never been written by a verb that records a timestamp
- **THEN** it is due, so a policy applied to an old value cannot wait out an interval that never started

### Requirement: `check` reports every entry past its deadline with the remedy that fits it

`safix check` SHALL report a finding for every opted-in entry whose deadline has passed, naming the entry, the policy, how long ago the deadline passed, and the remedy: `safix rotate <user> <name>` when the entry has a generator, `safix set <user> <name>` when it does not. The finding SHALL carry no value.

#### Scenario: A due generated value names rotate
- **WHEN** a generator-backed entry is past its deadline
- **THEN** `check` reports it with `safix rotate` as the remedy and exits non-zero

#### Scenario: A due typed value names set
- **WHEN** an entry without a generator is past its deadline
- **THEN** `check` reports it with `safix set` as the remedy

#### Scenario: Rotation clears the finding
- **WHEN** the entry is rotated or set
- **THEN** the next `check` carries no finding for it

### Requirement: `rotate` re-mints what a generator can re-mint

`safix rotate <user> <name>` SHALL regenerate one generator-backed entry now, with the cascade its dependents require, confirmed once unless `--yes` is given, and SHALL record the new timestamp. `rotate` on an entry with no generator SHALL refuse naming `safix set`. The value SHALL travel exactly the path `generate` uses.

#### Scenario: One entry is rotated now
- **WHEN** `safix rotate alice api-token` runs against a generator-backed entry
- **THEN** the value is re-minted and committed, the timestamp moves, and dependents are re-minted in order

#### Scenario: A typed value cannot be rotated by the verb
- **WHEN** `safix rotate alice mail-password` names an entry with no generator
- **THEN** the verb refuses naming `safix set alice mail-password`

### Requirement: `rotate --due` re-mints everything due and names what it cannot

`safix rotate --due [<user>]` SHALL regenerate every due generator-backed entry the user holds, in dependency order with cascades merged, SHALL list every due typed entry it cannot mint with `safix set` as the remedy, and SHALL exit zero when nothing is due.

#### Scenario: Everything due is rotated in one run
- **WHEN** `safix rotate --due --yes alice` runs with two due generated entries and one due typed entry
- **THEN** the two are re-minted and committed
- **AND** the typed entry is listed as needing `safix set` and the exit status is zero

#### Scenario: Nothing due is a quiet success
- **WHEN** `safix rotate --due` runs and no entry is past its deadline
- **THEN** it reports that nothing is due and exits zero

### Requirement: `rotation set` and `rotation unset` edit the declaration as text

`safix rotation set <user> <name> <policy>` SHALL add or replace the entry's policy in its declaration, parsed by the real parser before staging and committed; `safix rotation unset <user> <name>` SHALL remove it. Both SHALL refuse an entry or a policy the declarations do not define, and SHALL honour the delegation records the other scaffolding verbs honour.

#### Scenario: A policy is assigned from the command line
- **WHEN** `safix rotation set alice api-token quarterly` runs
- **THEN** the entry's declaration gains `rotation = "quarterly";`, the file parses, and the commit names the act

#### Scenario: An unknown policy is refused before editing
- **WHEN** the named policy is not declared
- **THEN** the verb refuses naming the declared policies and edits nothing

### Requirement: A workstation timer runs the due rotations unattended

The home-manager consumption module SHALL offer rotation timer options: whether the timer is enabled, the repository the verb runs in, the calendar expression, and environment for the identity. When enabled on Linux it SHALL install a systemd user service running `safix rotate --due --yes` in that repository and a timer firing on that calendar. It SHALL be off by default.

#### Scenario: The timer is installed when enabled
- **WHEN** a home profile enables the timer naming a repository and `daily`
- **THEN** a user service and a timer exist, the service runs the due rotation in that repository, and the timer fires daily

#### Scenario: Off by default
- **WHEN** a home profile sets no rotation option
- **THEN** no rotation unit exists

#### Scenario: A rotation that needs a prompt fails the unit rather than hanging
- **WHEN** the timer fires and the identity requires a pinentry or a card
- **THEN** the service fails with the underlying refusal and the repository is left uncommitted

### Requirement: The rotation timer's documentation states what enabling it commits to

The rotation timer's option documentation SHALL state that the identity must decrypt without a prompt or a card, that the timer commits locally and pushes nothing, and that machines receive rotated values on their next rebuild.

#### Scenario: The option says what cannot be inferred
- **WHEN** the description of the rotation timer's enable option is read
- **THEN** it states that the identity it runs under must decrypt without a prompt and without a card
- **AND** it states that the timer commits locally and pushes nothing, and that machines receive the rotated values on their next rebuild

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
