# encrypted-merge Specification

## Purpose

Resolve Git conflicts in encrypted storage without disclosing values or widening their audience.

## Requirements

### Requirement: Three-way resolution by entry

`safix merge` SHALL compare the index base, current and incoming values of governed documents, including those in a vault, without reading marker text as a document.
It SHALL take independent and identical edits, compare additions against absence and treat a deletion against an edit as a conflict.
It SHALL stage verified results under fresh encryption without committing or continuing the operation and name the next Git command.

#### Scenario: Two changes in one file

- **WHEN** the sides change different entries
- **THEN** the staged document decrypts to both changes and Git can continue

#### Scenario: Added on both sides

- **WHEN** both sides create the same document with distinct entries
- **THEN** the result includes both entries

#### Scenario: Removed declaration

- **WHEN** one side deletes a key no longer declared in a governed file
- **THEN** the deletion wins against an unchanged value and requires a choice against an edit
- **AND** other undeclared keys are merged by the same rule as declared keys

### Requirement: Resolve vault conflicts from the declaration repository

For a nested clone or submodule declared in `safix.toml`, safix SHALL resolve encrypted files and install the optional driver in the vault repository.
For a conflicted submodule pointer it SHALL prepare the merge of the two indexed vault commits without committing or staging a new pointer.

#### Scenario: Diverging submodule commits

- **WHEN** both commits are available and the vault is clean at stage two
- **THEN** safix prepares their merge in the vault and resolves its governed conflicts
- **AND** until the pointer is staged, `safix check` identifies the remaining step

#### Scenario: Missing submodule commit

- **WHEN** the other side's vault commit is unavailable
- **THEN** safix names the fetch command and changes neither checkout

### Requirement: Explicit choices

The command SHALL accept per-entry or blanket side choices and otherwise ask interactively with stage identities and available timestamps, hiding values by default.
Named choices SHALL override automatic decisions, with `user/entry` distinguishing identically named entries.

#### Scenario: Unanswered deletion against change

- **WHEN** no terminal or choice is available
- **THEN** the command lists the unresolved entries and leaves the file and index unchanged

#### Scenario: Rebase

- **WHEN** the current side is the branch being rebased onto
- **THEN** the prompt identifies that side and the replayed commit separately

### Requirement: Authority and companion files

Explicit resolution SHALL require resolved, evaluable declarations, encrypt only for the declared recipients, refuse to restore an observable removal and regenerate conflicting policy from declarations.
Generated outputs SHALL stay together with their public outputs, timestamps and definition records.
New SOPS recipients relative to the current file SHALL be listed by key and declared holder and require approval before publishing.

#### Scenario: Cleanly merged addition to the audience

- **WHEN** the declarations add a recipient without a Git conflict
- **THEN** resolution refuses without terminal approval or `--accept-recipients`

#### Scenario: Record conflict after a successful driver merge

- **WHEN** the staged document combines both edits and a record remains conflicted
- **THEN** the record follows the side matching the staged entry, preferring the current side if both match

#### Scenario: Hostile creation rule

- **WHEN** a rule adds an undeclared recipient
- **THEN** that recipient cannot read the result

#### Scenario: Mixed pair

- **WHEN** choices would split a key pair between versions
- **THEN** resolution refuses before staging either output

### Requirement: Optional Git driver

Only explicit setup SHALL install attributes and clone-local configuration.
The driver SHALL ignore working declarations and policy, require equal inspectable side audiences, encrypt to the current side's recipients and leave an ordinary conflict on any failure.

#### Scenario: Incoming access change or missing identity

- **WHEN** the incoming audience differs or a stage cannot be decrypted
- **THEN** the driver leaves the current file intact and returns failure

### Requirement: An open rotation stays with its entry

A merge SHALL preserve the pending or previous credential and its phase with the matching current entry, audience, definition and stamp.
A one-sided change to the unit SHALL be taken whole, regardless of blanket choices.
Changes to the unit on both branches or an explicit choice that would drop a rotation SHALL refuse.
The optional driver SHALL leave an ordinary conflict where it cannot establish this.

#### Scenario: Two candidates for one service

- **WHEN** both sides have different pending credentials for one entry
- **THEN** resolution refuses without staging a result or contacting the service

#### Scenario: An unrelated edit

- **WHEN** one side prepares a rotation and the other edits another entry in the same document without changing the audience
- **THEN** explicit resolution preserves the pending credential and the other entry's edit together
