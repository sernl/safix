## ADDED Requirements

### Requirement: Through a Connect server 1Password is read and never written

When `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are both set and non-empty, `safix sync 1password` SHALL refuse every run that chooses a mapping whose mode writes 1Password, with `safix::manager_mode_refused` and before the service's command is run, and SHALL serve `1password-to-safix` mappings.
`safix audit 1password` SHALL compare mappings of every mode.
Both SHALL run the service's command only as `item get`.
safix SHALL NOT read, print or store the value of either variable.

#### Scenario: A pull through a Connect server

- **WHEN** both variables are set and a chosen `1password-to-safix` mapping's item differs from safix
- **THEN** safix's entry takes the item's value
- **AND** the service's command was run only as `item get`

#### Scenario: A mode that writes

- **WHEN** both variables are set and a chosen mapping is `safix-to-1password`, `two-way` or `backup`
- **THEN** the run is refused with `safix::manager_mode_refused` naming the variables
- **AND** the service's command was not run

#### Scenario: One variable alone

- **WHEN** only one of the two variables is set
- **THEN** the ordinary session check runs and every mode is served

## MODIFIED Requirements

### Requirement: The session is the operator's, and it is checked before anything is read

A run SHALL check the session before any mapping's safix side is read, and SHALL refuse in the service's own words when it does not answer.
Through a Connect server the first item read SHALL be that check.
safix SHALL NOT sign in, SHALL NOT mint, hold, print or store a session token, and SHALL NOT pass one in an argument vector; session material SHALL be what the operator's environment carries into the child process.

#### Scenario: A signed-out run refuses before it decrypts anything

- **WHEN** a run begins with no authenticated session
- **THEN** it refuses, naming the declared account when one is declared and carrying the service's own message
- **AND** safix's own side of no mapping has been decrypted, because the check precedes the first read

#### Scenario: safix is not a keyring

- **WHEN** the commands a run may issue are enumerated
- **THEN** none of them signs in, signs out, creates or revokes a credential of the service
- **AND** the reason is recorded: the store is a store being written, never a keyring being managed

#### Scenario: A session never becomes an argument

- **WHEN** session material reaches a child process
- **THEN** it reaches it in that child's environment, inherited from the operator's own
- **AND** it is never placed in an argument vector, because a process's arguments are readable by every user on the machine while its environment is not
