## ADDED Requirements

### Requirement: A completion's evaluation can be bounded, and nushell's is

`--candidates` SHALL read `SAFIX_COMPLETION_DEADLINE` as a whole number of seconds above zero; with it set, an evaluation still running that long after the run began SHALL be killed and the names it was to yield SHALL NOT be offered or cached. Any other value SHALL set no deadline. The evaluation SHALL stay in the caller's process group. The nushell script SHALL set the variable, to ten unless the operator set it.

#### Scenario: nushell gives the line back from a slow evaluation

- **WHEN** a Tab in an interactive nushell starts an evaluation that would run for a minute, and Ctrl-C is typed
- **THEN** the evaluation has ended within ten seconds of starting, give or take a loaded machine
- **AND** within two seconds after it ended, the next line typed runs

#### Scenario: The deadline kills the evaluation

- **WHEN** an evaluation is still running at its deadline
- **THEN** that process is no longer running when the evaluation returns
- **AND** the evaluation fails as timed out

#### Scenario: Other shells are unbounded and still interruptible

- **WHEN** a Tab in bash or zsh starts a slow evaluation and Ctrl-C is typed, with `SAFIX_COMPLETION_DEADLINE` unset
- **THEN** the interrupt ends the evaluation and the line is the operator's again
