# agreement-record Specification

## Purpose

What a two-way mapping remembers of the value both sides last agreed on, so a later run can tell which side moved while someone who reads the record alone learns as little of the value as a salted, slow hash gives.

## Requirements

### Requirement: The record of an agreement is a salted, memory-hard hash

On every store target a two-way mapping SHALL record its last agreement as one line naming a format, the parameters of a memory-hard hash, a random salt made for that record, and the hash of the agreed value, and SHALL record neither the value nor an unsalted digest of it.
A record SHALL be checked by recomputing the hash of a value under the record's own salt and parameters, compared in constant time.

#### Scenario: One value agreed on in several stores

- **WHEN** two-way mappings of one value on several stores record their agreements
- **THEN** no two records are alike
- **AND** none holds the value or its SHA-256 digest

### Requirement: A run that writes neither side writes no record

A two-way run whose sides agree, or that ends in a conflict, SHALL leave the record as it was.

#### Scenario: A second run over agreeing sides

- **WHEN** `safix sync` runs again after converging
- **THEN** every store holds the same value and the same record as before

### Requirement: An unsalted record is honoured until it is replaced

A record in the format earlier releases wrote SHALL be checked as that format defines, and SHALL be replaced by the current format when the mapping next records an agreement, and by nothing else.

#### Scenario: An unsalted record, then a change in the store

- **WHEN** a mapping holds an unsalted record of the value both sides hold and `safix sync` runs
- **THEN** the record is unchanged
- **AND** once the store's value changes, the next run pulls it into safix and writes a salted record

### Requirement: A record that does not read is refused

Where the two sides differ and the record is damaged, asks for more than safix spends on a check, or is in a format this release does not read, the mapping SHALL be reported as not judged with `safix::sync_memory_unreadable`, the run SHALL exit non-zero, and neither side nor the record SHALL be written.

#### Scenario: A record from a newer release

- **WHEN** the store's value has changed and the record begins with an unknown format
- **THEN** the mapping is not judged, and both sides and the record are left as they were
