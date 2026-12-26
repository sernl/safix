## ADDED Requirements

### Requirement: A passphrase-encrypted identity file is unlocked at a terminal only

An age identity file encrypted with a passphrase SHALL be unlocked by asking for the passphrase on the terminal without echo, at most once per run, and its identities SHALL be kept in memory and never written to a file.
Without a terminal the run SHALL be refused as `safix::identity_passphrase_needs_terminal` before anything is decrypted, and SHALL NOT read the passphrase from standard input.
safix SHALL NOT append an identity to such a file.

#### Scenario: The file opens a value at a terminal

- **WHEN** `safix get` reads a value with a passphrase-encrypted identity file and the passphrase is typed at the prompt
- **THEN** the value is printed
- **AND** the prompt appeared once and the passphrase was not echoed
- **AND** no file holds the passphrase or a plain identity afterwards

#### Scenario: A wrong passphrase is refused

- **WHEN** a wrong passphrase is typed
- **THEN** the run is refused as `safix::identity_passphrase_rejected`, naming the file, and prints nothing

#### Scenario: No terminal is a refusal

- **WHEN** the run has no terminal and the passphrase arrives on standard input
- **THEN** the run is refused saying there is no terminal to ask on

#### Scenario: keygen does not append to it

- **WHEN** `safix keygen --kind age` runs with such a file as the identity file
- **THEN** it is refused as `safix::identity_file_encrypted` and the file is unchanged
