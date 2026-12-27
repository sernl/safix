# bridge-transfer Specification Delta

## MODIFIED Requirements

### Requirement: Each transferred mapping is its own commit

A transfer SHALL commit each mapping separately, naming the mapping, and SHALL NOT combine several mappings into one commit.
With a vault declared the commit SHALL still be the mapping's own and SHALL name nothing, as every commit at the vault root does.

#### Scenario: One mapping, one commit

- **WHEN** a run transfers several mappings into safix
- **THEN** each produces its own commit

#### Scenario: The export direction commits where the value landed

- **WHEN** a run transfers a mapping into clan
- **THEN** it makes no commit in the consumer's own repository, where nothing changed
- **AND** each mapping is one invocation of clan's write, which commits what it wrote in clan's store repository, or nowhere when clan's external age store is not a git repository

#### Scenario: The commit names the mapping and not the value

- **WHEN** a transfer's commit message is read and no vault is declared
- **THEN** it names the mapping and the direction
- **AND** it names no value

#### Scenario: The reason for single-intent commits is recorded

- **WHEN** the commit discipline is documented
- **THEN** it states that a combined commit's message cannot say what it did without naming values
- **AND** it states that reverting one mapping should not revert the others
