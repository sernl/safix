# pass-descendant-sync Specification

## Purpose

How entries of gopass and passage stores are kept in step with safix entries through each tool's own commands, in the layout the `pass` target writes.

## Requirements

### Requirement: gopass and passage entries converge through their own commands

safix SHALL converge each mapping declared under `flake.safix.gopass.mappings` or `flake.safix.passage.mappings` with the entry at its path, in the declared mode, carrying `username`, `url`, `notes` and `tags`.
A value and its fields SHALL cross only on the command's standard input and standard output.
Every write SHALL be read back and refused where the store gives back anything else.

#### Scenario: A push round-trips

- **WHEN** a push writes a value of several lines and a username
- **THEN** the tool's own `show` prints the value and then the username
- **AND** a second run writes nothing

#### Scenario: The value is in no argument vector

- **WHEN** a push writes a value
- **THEN** no argument vector and no environment variable of the tool contains it

### Requirement: A store or an entry that cannot be read is refused, not taken for absent

A run SHALL refuse before any mapping is read where the store is not there.
An entry that does not decrypt SHALL be refused naming the command the operator runs, and SHALL NOT be overwritten in any mode.
No mode SHALL remove an entry.

#### Scenario: An entry does not decrypt

- **WHEN** a `backup` mapping's entry exists and the operator's key does not open it
- **THEN** the mapping is refused and the entry is as it was

#### Scenario: A path names a folder

- **WHEN** a mapping's path is a folder of the store
- **THEN** it counts as no entry, and the listing is never taken for a value

### Requirement: The two-way memory is an entry of its own

A `two-way` mapping SHALL record a salted, slow hash of its last agreement in the entry `<path>.safix-sync-state`, and a declaration naming such a path SHALL be refused at evaluation.

#### Scenario: The person changes the entry

- **WHEN** the entry changed since the last agreement and safix's value did not
- **THEN** `safix sync` writes the entry's value into safix
