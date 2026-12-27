# bridge-sync Specification Delta

## MODIFIED Requirements

### Requirement: The report names mappings and their outcome, never a value

Each two-way mapping `sync`'s clan target acts on SHALL be reported as unchanged, updated toward safix, updated toward clan, conflict, or refused with its reason, and no value and no digest SHALL appear in any report, refusal, or commit message.
With a vault declared a commit at the vault root SHALL name nothing, as every commit there does.

#### Scenario: The report is complete and value-free

- **WHEN** a run finishes over any mix of outcomes
- **THEN** every mapping it acted on appears with exactly one of the five outcomes
- **AND** no output names a value or the digest recorded for it

#### Scenario: Each write is its own commit

- **WHEN** a two-way convergence writes safix's side and records the agreement, with no vault declared
- **THEN** the value and the agreement are two separate commits, each naming only the mapping and what it did
