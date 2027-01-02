## ADDED Requirements

### Requirement: A supported store is exercised through its real tool

The real-client checks SHALL report the result of each shared case by target and platform, including reasons where a case does not apply.
An outgoing value SHALL round trip exactly or be refused before a known lossy conversion.
The target SHALL refuse an ambiguous address and a detected intervening change rather than selecting an item or overwriting the change.
A versioned server SHALL enforce the version read, including on creation.
Each client call SHALL be limited to two minutes with a terminal on standard error, or five seconds without one except for KeePassXC, which SHALL have thirty seconds without a terminal.
A timeout SHALL stop further calls to that store in the run.

#### Scenario: A client stops responding after a direct write

- **WHEN** the client accepts a write but does not exit before the deadline
- **THEN** safix warns the operator that the write may have succeeded and does not report agreement

#### Scenario: A command loses its reply

- **WHEN** a store accepts a write but the response is lost
- **THEN** the run does not claim a successful write and the next run reads the actual store before deciding again

#### Scenario: The destination cannot represent a value

- **WHEN** a line-oriented password prompt would split the value
- **THEN** safix refuses the write and preserves the previous item

### Requirement: Preview uses the sync decision

`sync --dry-run` SHALL read the selected stores and apply the same mode and group decisions as a normal sync, identifying the output as a plan without writing values, fields or agreement records.

#### Scenario: A two-way mapping diverged

- **WHEN** both sides changed since the last agreement and the operator previews the mapping
- **THEN** the preview reports a conflict, exits unsuccessfully and leaves both sides and the agreement alone

### Requirement: Rotation can verify its outbound copies

A scheduled store sync SHALL select mappings by rotated entry or field source, SHALL NOT pull, and SHALL require a fresh comparison before reporting agreement.

#### Scenario: A changed backup

- **WHEN** a rotated entry differs from a populated backup
- **THEN** the check refuses without changing the backup or the rotated entry
