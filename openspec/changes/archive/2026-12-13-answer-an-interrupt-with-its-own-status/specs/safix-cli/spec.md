## ADDED Requirements

### Requirement: An interrupted run ends with the signal's own status

A run that receives `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` SHALL sweep its scratch registry and exit 130, 143, 129 or 131 respectively.
Where the run's own thread ends in a refusal after such a signal was received, the run SHALL exit with that signal's status and SHALL NOT report the refusal.

#### Scenario: A keyboard interrupt while sops creates the file

- **WHEN** the interrupt key is pressed while `set` waits on sops to create a file that does not exist yet, so sops dies of the same signal
- **THEN** the run exits 130
- **AND** it does not report that sops could not create the file
- **AND** no candidate document, no created directory and no commit remain

### Requirement: A signal received during a subprocess stops the write after it

The status of an interrupting signal SHALL be recorded inside the signal handler, at delivery.
A run that receives such a signal while it waits on a subprocess SHALL see it at the check it makes once that subprocess has been waited on, before it renames, commits or records anything.
A signal the run forwards to a `safix run` child SHALL NOT be read as the run's own.

#### Scenario: A signal to the run alone while sops finishes encrypting

- **WHEN** the run alone receives `SIGINT` while `set` waits on sops to encrypt the candidate, and sops then finishes successfully at once
- **THEN** the run exits 130
- **AND** the file it was writing and its value are unchanged

#### Scenario: A signal forwarded to a delivery child

- **WHEN** `safix run` forwards a `SIGTERM` to the command it is running
- **THEN** the signal is cleared from the run's own record
- **AND** no later check of the run reads it as an interruption of the run
