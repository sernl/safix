## ADDED Requirements

### Requirement: A run without a terminal answers its prompts from one stream

A run with no controlling terminal SHALL read every prompt's answer and every confirmation from standard input, in the order it asks them: generators in dependency order, and a generator's prompts in the byte order of their names.
A run with a controlling terminal SHALL read them from the terminal even when standard input is redirected.

#### Scenario: Two prompts from one stream

- **WHEN** a generator declares a `multiline-hidden` prompt `key` and a `line` prompt `label`, and a run without a terminal is given two lines, a line reading `EOF`, and one more line
- **THEN** `key` is answered with the two lines and `label` with the last line
