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

## MODIFIED Requirements

### Requirement: The report names mappings and never values

Each selected mapping SHALL have an outcome, including when it could not be judged.
The report SHALL name diverged fields without their content and SHALL NOT expose values, their derivatives or credentials.
It SHALL state that unmapped items were not checked.

#### Scenario: A mapped field differs

- **WHEN** a selected Login differs in notes
- **THEN** the report identifies the mapping and field without printing either side’s notes

#### Scenario: An undeclared item shares a folder

- **WHEN** sync reads a mapped item
- **THEN** each item search includes the selected title and no inventory is requested
- **AND** the JSON target has an empty `lingering` array and `lingering_checked: false`

#### Scenario: A title has no search term

- **WHEN** the title would reduce to an empty search in the client
- **THEN** safix refuses with `safix::bitwarden_blank_search` without requesting items

### Requirement: audit compares the vault without writing, scoped to the bitwarden target

Bare or targeted audit SHALL compare both sides of each selected mapping without writing either side.
It SHALL NOT list the vault or a folder for unmapped items.
The exit status SHALL answer whether the compared mappings agree.

#### Scenario: An unrelated item shares a folder with an agreeing mapping

- **WHEN** audit checks the mapping
- **THEN** it searches by the declared title and reports agreement without creating, editing or deleting anything
- **AND** the text says unmapped items were not checked
- **AND** the JSON target has an empty `lingering` array and `lingering_checked: false`
