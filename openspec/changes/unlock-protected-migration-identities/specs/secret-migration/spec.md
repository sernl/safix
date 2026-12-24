## ADDED Requirements

### Requirement: A passphrase-protected identity is asked for once and left nowhere

A plan identity whose `ageKeyFile` is protected by a passphrase SHALL be unlocked once per run, by a passphrase safix reads from the terminal, before any source is read, and once when the plan names the file as both source and target.
The unlocked identities SHALL be held only in safix's memory for the run and SHALL be written to no file.
A run with no controlling terminal SHALL be refused naming the identity, before any source is read.
The receipt SHALL record the identity path the plan named.

#### Scenario: A protected identity on a terminal

- **WHEN** a declared plan whose source and target identity is a passphrase-protected age file runs on a terminal and the passphrase is typed once
- **THEN** the passphrase is asked for once
- **AND** the value opens for the identity behind the passphrase
- **AND** nothing in staging, in the repository or beside the plan holds an unlocked identity afterwards

#### Scenario: A protected identity with no terminal

- **WHEN** the same plan runs with no controlling terminal
- **THEN** the run is refused saying the identity is encrypted with a passphrase and there is no terminal

### Requirement: A plugin identity is read through its plugin

A plan identity file holding an age plugin identity SHALL be passed to `age` and `sops` as it is, and each SHALL run the plugin from `PATH` to read the source and to verify the candidate.

#### Scenario: A plugin source identity

- **WHEN** a declared plan whose source and target identity is a plugin identity runs with the plugin on `PATH`
- **THEN** the value lands, and opens for the plugin identity and for the person's software key
