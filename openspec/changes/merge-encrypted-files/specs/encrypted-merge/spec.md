# Spec delta

## Purpose

Resolve Git conflicts in encrypted storage without disclosing values or widening their audience.

## ADDED Requirements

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

### Requirement: Explicit choices

The command SHALL accept per-entry or blanket side choices and otherwise ask interactively with stage identities and available timestamps, hiding values by default.

#### Scenario: Unanswered deletion against change

- **WHEN** no terminal or choice is available
- **THEN** the command lists the unresolved entries and leaves the file and index unchanged

#### Scenario: Rebase

- **WHEN** the current side is the branch being rebased onto
- **THEN** the prompt identifies that side and the replayed commit separately

### Requirement: Authority and companion files

Explicit resolution SHALL require resolved, evaluable declarations, encrypt only for the declared recipients, refuse to restore an observable removal and regenerate conflicting policy from declarations.
Generated outputs SHALL stay together with their public outputs, timestamps and definition records.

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
