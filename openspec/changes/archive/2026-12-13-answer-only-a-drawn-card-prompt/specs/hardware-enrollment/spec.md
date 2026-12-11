## ADDED Requirements

### Requirement: A card tool's hidden prompt is answered only once it is drawn

Enrollment SHALL answer a card tool's hidden prompt only while the terminal's echo is off, no output has arrived for a polling interval, and the line the tool has not yet ended holds non-whitespace output that arrived after the previous answer.
Output the tool ended with a newline SHALL NOT count as a prompt.

#### Scenario: Commentary before the prompt draws no answer

- **WHEN** a card tool prints a line of progress, turns echo off, and draws its PIN prompt only after a pause
- **THEN** the PIN is written once, after the prompt is drawn
- **AND** the tool reads it and the run does not report the PIN as rejected

#### Scenario: The newline closing a hidden read is not another prompt

- **WHEN** a card tool reads the PIN and writes a newline while echo is still off
- **THEN** nothing further is written to the terminal
