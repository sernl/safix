# Spec delta

## ADDED Requirements

### Requirement: Identify unmerged storage

`check` and commands reading a governed document SHALL identify its unmerged index state and point to `safix merge` before attempting to interpret the working file.

#### Scenario: No visible conflict markers

- **WHEN** a failed driver leaves the current ciphertext intact but Git records conflicting stages
- **THEN** checking or reading the file reports an unresolved merge and names the path
