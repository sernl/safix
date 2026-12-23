## MODIFIED Requirements

### Requirement: The audit reports clan vars no declared mapping accounts for

For every machine this capability enumerates for a currently declared mapping, the audit verb SHALL enumerate the vars clan's own command reports holding a value for that machine, and SHALL report as information each one whose id no currently declared mapping's clan side claims, including a var whose only mapping has since been removed.
A var clan reports as not set SHALL NOT be reported, and no line of a public var's value SHALL be read as a var.

#### Scenario: A var no mapping names is reported

- **WHEN** a machine enumerated for a declared mapping holds a var that no currently declared mapping's clan side claims
- **THEN** the audit reports it naming the machine and the var
- **AND** nothing is written on either side of the boundary

#### Scenario: A removed mapping's var keeps appearing until a person acts

- **WHEN** a mapping is removed from the declarations after its var was created
- **THEN** the next audit reports that var among the ones no mapping names
- **AND** the var is not deleted, exported, or imported by the audit

#### Scenario: A declared var without a value is not lingering

- **WHEN** clan reports a var of an enumerated machine as `<not set>`, and no declared mapping claims it
- **THEN** the audit does not report it

#### Scenario: A multi-line public value is one var

- **WHEN** clan prints a public var whose value spans several lines
- **THEN** the audit counts that var once, by its id, and reads none of the value's lines as a var

#### Scenario: This is the clan target's own lingering report, alongside keepassxc's

- **WHEN** `audit` runs bare or with `clan` as its target
- **THEN** this requirement's lingering report is what appears for clan vars
- **AND** naming `keepassxc` as the target instead surfaces `keepassxc-sync`'s own lingering report, which `rename-transfer-verbs` adds as that capability's parallel gap-fill
