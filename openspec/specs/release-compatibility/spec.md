# release-compatibility Specification

## Purpose

Keep projects, automation, stored files and installed machines working across 1.x releases, and make a reader that meets a newer format refuse by name.

## Requirements

### Requirement: Preserve user interfaces within 1.x

Safix SHALL continue to consume earlier 1.x declarations, stored data, installation state, bundles and migration plans and retain documented command behavior and machine-readable output.
An incompatible new format SHALL be distinguishable to earlier readers before they act.
Deprecation SHALL name a replacement and retain the old behavior throughout 1.x.

#### Scenario: A command gains a flag

- **WHEN** an optional flag is added without changing existing forms
- **THEN** the recorded command forms still pass

#### Scenario: A JSON report gains a field or value

- **WHEN** a report adds an optional field or extends a list of values documented as open
- **THEN** the comparison accepts the addition but rejects a new value in a closed list

#### Scenario: A recorded interface changes meaning

- **WHEN** a flag changes arity, a refusal is renamed, an option changes default or a schema changes an existing field type
- **THEN** the compatibility check fails and identifies the difference

### Requirement: Refuse unreadable stored formats

Safix SHALL refuse unsupported record formats with a stable code and an upgrade remedy before relying on or replacing the record.
An unversioned installation receipt from 0.9 SHALL remain readable.

#### Scenario: A future record exists

- **WHEN** a generator definition, age audience, agreement or installation receipt uses an unsupported version
- **THEN** safix refuses rather than treating it as missing or stale

#### Scenario: A machine receives a newer bundle

- **WHEN** a bundle uses an unsupported version, even with additional fields
- **THEN** the machine reports `safix::bundle_version_unknown` and retains the current installation

### Requirement: Exercise published releases

The upgrade check SHALL run published binaries against disposable flake and declaration-file projects and exercise both directions of each supported transition.

#### Scenario: A team upgrades

- **WHEN** the candidate checks, reads, edits, rotates, merges and installs data from an earlier release
- **THEN** requested values change, unrelated data survives and the old reader can still use the shared format or refuses by name

#### Scenario: A host upgrades

- **WHEN** the binary changes on a configured host
- **THEN** boot installs the previous values, update installs the new ones and rollback restores the previous values
