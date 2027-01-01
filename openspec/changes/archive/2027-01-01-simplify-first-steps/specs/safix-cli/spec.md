## ADDED Requirements

### Requirement: First-use guidance

Help SHALL lead with five everyday commands and an example before the remaining commands grouped by purpose.
A bare invocation SHALL give one next step on standard error and exit 1 without evaluating declarations or opening a secret.

#### Scenario: Choosing the next step

- **WHEN** a person runs safix without arguments
- **THEN** an empty directory gets a project setup step, a project with no discovered identity gets key guidance, and a configured project gets a read-only starting command

#### Scenario: Missing creation policy

- **WHEN** set needs a new SOPS document and its project has no creation policy
- **THEN** it refuses with safix::no_creation_rule and directs the user to safix fix before asking for the value
- **AND** a parent directory's policy cannot supply recipients

#### Scenario: Experimental target

- **WHEN** a person reads sync help
- **THEN** each target not exercised against its actual service or local tool is marked experimental without changing normal or JSON output
