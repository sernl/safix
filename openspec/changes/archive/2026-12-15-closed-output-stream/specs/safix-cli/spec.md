# Spec Delta

## ADDED Requirements

### Requirement: A closed output stream ends the run like an interruption

A run whose write to standard output or standard error fails SHALL stop at that write, sweep its scratch registry, and exit 141 when the reader closed the pipe, or 1 for any other failure. It SHALL NOT panic, and SHALL NOT go on to change the repository after the failed write.

#### Scenario: A listing nobody reads

- **WHEN** `safix list alice` writes to a pipe whose reader has exited
- **THEN** the run exits 141
- **AND** standard error is empty

#### Scenario: An import nobody reads

- **WHEN** `safix import .env --delete-source --yes` writes both streams to a pipe whose reader has exited
- **THEN** the run exits 141 before importing anything
- **AND** `.env` still exists and no commit was made
