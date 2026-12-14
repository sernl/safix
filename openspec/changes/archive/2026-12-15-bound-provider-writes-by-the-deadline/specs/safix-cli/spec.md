## MODIFIED Requirements

### Requirement: The endpoint refuses a terminal

Bare `safix provider` SHALL refuse with `safix::provider_on_terminal` when its standard input or its standard output is a terminal, stating that secretspec runs it and naming `safix provider register`.

#### Scenario: A person types the verb

- **WHEN** `safix provider` runs with a terminal on standard input
- **THEN** it exits non-zero with `safix::provider_on_terminal`
- **AND** it reads nothing from standard input

#### Scenario: Standard output is a terminal

- **WHEN** `safix provider` runs with a pipe on standard input and a terminal on standard output
- **THEN** it exits non-zero with `safix::provider_on_terminal`
- **AND** it writes no frame
