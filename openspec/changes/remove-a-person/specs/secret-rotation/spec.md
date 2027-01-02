## ADDED Requirements

### Requirement: Account for exposure independently of rotation deadlines

`removeuser`, `group remove` and `fix` SHALL record lost access to stored values without storing the values or their digests.
`check` SHALL fail and `list` SHALL mark exposed entries until verifiably changed, including retirement of a service credential, or explicitly accepted with a committed reason.

#### Scenario: A shared document loses a reader

- **WHEN** a group member leaves and the operator rewraps the file
- **THEN** each value in that document remains exposed until settled independently

#### Scenario: Bulk replacement

- **WHEN** an operator runs `rotate --exposed`
- **THEN** generators run in dependency order and the report names commands for remaining entries

#### Scenario: Explicit acceptance

- **WHEN** an operator runs `rotate --accept-exposure alice token --reason TEXT`
- **THEN** the reason is committed and a later removal opens a new exposure

#### Scenario: Rewriting an unchanged value

- **WHEN** a writer gives safix the same value or safix cannot compare it with the previous one
- **THEN** the entry remains exposed

#### Scenario: A continuing reader changes keys

- **WHEN** a person, machine or recovery recipient replaces a key without losing access
- **THEN** `fix` reports the change, asks once on a terminal and opens exposures only with approval or `--record-key-loss`

#### Scenario: Lost exposure history

- **WHEN** the record is missing after being committed or the checkout is too shallow to tell
- **THEN** signed and unsigned projects refuse to report no exposures

#### Scenario: Concurrent replacement and removal

- **WHEN** one branch settles an exposure and another removes a further reader
- **THEN** the newer exposure remains open or the merge reports a conflict

#### Scenario: Unsigned exposure history in a signed project

- **WHEN** `check` reports a project that has recorded exposures
- **THEN** the text report names the last change to the record and counts open and accepted entries, or reports that the record is missing
- **AND** it identifies the last acceptance by commit and claimed Git author without printing the reason
- **AND** it warns when a still-declared open entry vanished in the latest edit without a recorded replacement
