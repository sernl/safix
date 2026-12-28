## MODIFIED Requirements

### Requirement: check's exit status follows its failing findings

`safix check` SHALL exit non-zero when at least one failing finding is reported and zero otherwise.
Every finding SHALL fail except one a requirement calls a note, and its `fails` flag SHALL say which it is.
The closing line SHALL count failing findings only.

#### Scenario: Notes alone exit zero

- **WHEN** the only findings are notes
- **THEN** `check` prints them, closes by stating that no drift was found and that the notes above qualify it, and exits zero

#### Scenario: A failing finding beside a note exits non-zero

- **WHEN** a note and a failing finding are both reported
- **THEN** the closing line counts the failing finding and not the note
- **AND** `check` exits non-zero
