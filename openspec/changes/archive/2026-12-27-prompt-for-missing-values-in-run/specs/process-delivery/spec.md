## ADDED Requirements

### Requirement: run asks for the selected values it is missing when told to

Under `--set-missing`, at a terminal, `run` SHALL ask for each selected required entry that holds no value and has no generator, writing and committing each answer as `set --missing` does, and SHALL then start the command.
It SHALL NOT ask for an entry the selection does not name, and SHALL refuse with `safix::missing_needs_terminal` before reading anything when standard input is not a terminal.

#### Scenario: A fresh clone's run asks and starts

- **WHEN** `api_token` holds no value, `db_password` holds one, `other_key` holds none, and `safix run --set-missing --only api_token --only db_password -- <command>` runs at a terminal
- **THEN** it asks for `api_token` alone, commits the answer, and starts the command with both values

#### Scenario: No terminal

- **WHEN** the same run has no terminal on standard input
- **THEN** it is refused with `safix::missing_needs_terminal`
