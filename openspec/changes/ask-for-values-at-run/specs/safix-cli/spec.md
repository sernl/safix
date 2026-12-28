## ADDED Requirements

### Requirement: Declared text is shown inert

What safix writes to standard error, and a description `list` prints, SHALL carry no control character but a line feed and a tab and no mark that reorders text; each SHALL be written as `\u{…}`.
A declared description SHALL be shown on one line.

#### Scenario: An escape sequence in a description

- **WHEN** an entry a run asks for is described with an escape sequence that clears the line
- **THEN** the question shows the sequence spelled out, and the terminal acts on none of it

### Requirement: A listing evaluates no contract it does not need

Under a flake, `list` with neither `--json` nor a selected profile SHALL NOT evaluate the contract, and SHALL NOT name the entries declared `stored = false`.

#### Scenario: A contract that does not evaluate

- **WHEN** `flake.safix.lib.contract` fails to evaluate and `safix list` runs without `--json`
- **THEN** it prints the person's entries and exits 0
