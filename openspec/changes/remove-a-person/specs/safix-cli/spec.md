## ADDED Requirements

### Requirement: Remove a person in one reviewed operation

`safix removeuser NAME` SHALL show the references and readable entries, refuse self-removal or unsafe edits, and commit declarations, policy, exposures and re-encryption together, vault first when separate.
The command SHALL require `--successor NAME` or `--discard-entries` for held entries and preserve signing review.

#### Scenario: A departing holder

- **WHEN** alice removes bob with alice as successor
- **THEN** alice can read the transferred entries and bob cannot decrypt later writes

#### Scenario: An unsupported declaration

- **WHEN** any reference is computed or ambiguous
- **THEN** the command names what needs editing and leaves both repositories unchanged

#### Scenario: Review without publication

- **WHEN** the operator passes `--dry-run`
- **THEN** the command lists affected references and remedies without publishing changes
