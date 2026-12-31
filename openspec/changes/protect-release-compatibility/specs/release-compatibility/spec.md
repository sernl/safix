## ADDED Requirements

### Requirement: Preserve user interfaces within 1.x

Safix SHALL continue to consume earlier 1.x declarations, stored data, installation state, bundles and migration plans and retain documented command behavior and machine-readable output.
An incompatible new format SHALL be distinguishable to earlier readers before they act.
Deprecation SHALL name a replacement and retain the old behavior throughout 1.x.

#### Scenario: A command gains a flag

- **WHEN** an optional flag is added without changing existing forms
- **THEN** the recorded command forms still pass

#### Scenario: A recorded interface changes meaning

- **WHEN** a flag changes arity, a refusal is renamed, an option changes default or a schema changes an existing field type
- **THEN** the compatibility check fails and identifies the difference

### Requirement: Exercise published releases

The upgrade check SHALL run published binaries against disposable flake and declaration-file projects and exercise both directions of each supported transition.

#### Scenario: A team upgrades

- **WHEN** the candidate checks, reads, edits, rotates, merges and installs data from an earlier release
- **THEN** requested values change, unrelated data survives and the old reader can still use the shared format or refuses by name

#### Scenario: A host upgrades

- **WHEN** the binary changes on a configured host
- **THEN** boot installs the previous values, update installs the new ones and rollback restores the previous values
