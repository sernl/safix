# onboarding Specification Delta

## MODIFIED Requirements

### Requirement: Each imported value takes the path set takes, one entry and one commit at a time

Every value SHALL be written through the same sequence, refusals and recipient check that `safix set` uses, with its own commit naming the entry and the source file's name and never the value.
With a vault declared that commit SHALL name neither, as every commit at the vault root does.
An interrupted run SHALL leave every finished entry committed and every unfinished one unwritten, and re-running the same import SHALL resume by reporting the finished entries as already held.

#### Scenario: A rerun after an interruption converges

- **WHEN** an import of five keys is interrupted after the second commit and then run again
- **THEN** the second run reports two entries as already held and imports the other three
- **AND** no entry is written twice
