## ADDED Requirements

### Requirement: A staged value is described in the sync document

A `sync/1` mapping whose value was written to a version the store has not deployed SHALL carry `staged`, an object with the version's id as `version`, its number as `number` and the command that deploys it as `deploy`, and its `outcome` SHALL be `updated`.
Every other mapping SHALL carry no `staged`.

#### Scenario: A Worker's secret is staged

- **WHEN** `safix sync cloudflare-worker --json` stages a secret in version 8
- **THEN** the mapping's `outcome` is `updated` and `staged.number` is 8
- **AND** the document holds no value
