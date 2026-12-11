## ADDED Requirements

### Requirement: A card tool prompts only on the wrapper's terminal

Enrollment SHALL run each card tool whose prompts it answers as the leader of a new session whose controlling terminal is the pseudo-terminal it answers on, so that a prompt the tool makes on `/dev/tty` reaches that pseudo-terminal and never the operator's terminal.
The program that leads the session SHALL do nothing but make the session and execute the tool, resolved to an absolute path beforehand.

#### Scenario: A tool prompting on its controlling terminal is answered by the wrapper

- **WHEN** a card tool prompts for its PIN on `/dev/tty` during a run whose own session is controlled by the operator's terminal
- **THEN** the prompt reaches the wrapper and the generated PIN answers it
- **AND** nothing typed on the operator's terminal is read by the tool

#### Scenario: A run with no terminal of its own

- **WHEN** a card tool prompts on `/dev/tty` during a run that leads its own session and has no controlling terminal
- **THEN** the prompt reaches the wrapper and the generated PIN answers it

### Requirement: A card tool whose session cannot be made is not run

When the session a card tool would lead cannot be made, enrollment SHALL NOT run the tool and SHALL refuse with `safix::card_session_unavailable` rather than running it in the run's own session.

#### Scenario: The session cannot be made

- **WHEN** the session leader's standard input is not a terminal it can make its session's own
- **THEN** it exits without running the tool and says why
- **AND** enrollment refuses with `safix::card_session_unavailable`

### Requirement: Enrollment survives running as a session leader

The wrapper SHALL open its pseudo-terminal without making it the run's controlling terminal, so that a run that leads its own session and has no controlling terminal is not hung up when a card drive ends.

#### Scenario: Enrollment started by setsid

- **WHEN** `safix enroll` runs as the leader of its own session with no controlling terminal
- **THEN** every card tool is driven to its end, each prompt answered exactly once
- **AND** the run does not end with a hangup between one drive and the next
