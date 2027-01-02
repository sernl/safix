## ADDED Requirements

### Requirement: Refresh before editing a versioned item

The transport SHALL compare the original revision with the refreshed revision before editing and check the stored result after writing.

#### Scenario: A second client changed an item

- **WHEN** the refreshed revision differs from the one used for the decision
- **THEN** safix refuses the mapping without sending the stale edit

### Requirement: Isolate the live contract

The live test SHALL require owner approval of a manual dispatch on an allowed branch and use an empty test account.

#### Scenario: A foreign item is present

- **WHEN** inventory contains an item outside the test run
- **THEN** the job stops before creating or deleting any item
