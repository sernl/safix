# access-log delta

## ADDED Requirements

### Requirement: A value read from a mapped store is recorded with the store that answered

A value `run`, `env` or `get` reads from a mapped store SHALL be recorded once the store has answered and before any value of the run is delivered.
Where that record cannot be written under the failure mode `refuse`, nothing SHALL be delivered.
The record SHALL carry `fallback`, an object of each such entry to the word of the store that answered, and every other record SHALL omit it.

#### Scenario: The store that answered is recorded

- **WHEN** `safix run` reads `api_token` from 1Password with the log enabled
- **THEN** the run's one record is in the log before the command is started, its `fallback` is `{"api_token": "1password"}`, and `safix log` shows the store beside the entry

#### Scenario: One record for both sources

- **WHEN** a run took `held` from openbao and was answered for `code`, declared `stored = false`
- **THEN** its one record carries `"fallback": {"held": "openbao"}` and `"asked": ["code"]`

#### Scenario: A store that refused leaves no record

- **WHEN** the store ends the run with its refusal
- **THEN** no value was revealed and no record is written

#### Scenario: safix held every value

- **WHEN** no value of a run came from a store
- **THEN** its record is the one it wrote before this field existed
