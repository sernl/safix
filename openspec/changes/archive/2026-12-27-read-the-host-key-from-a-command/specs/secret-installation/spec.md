## ADDED Requirements

### Requirement: An SSH key may be read from a command

An installation whose manifest names `ageSshKeyCommand` SHALL run that argument vector without a shell, read the SSH private key from its standard output into memory, and convert it by handing it to the converter on standard input.
The key SHALL NOT be written to a file or placed in an argument vector, and a command that fails, prints nothing or prints a key that does not convert SHALL refuse the installation.

#### Scenario: The command's key decrypts

- **WHEN** a manifest's only identity is a command printing an ed25519 key whose age form is a document's recipient
- **THEN** the installation decrypts the document, and its output does not contain the key

#### Scenario: A failing command is a refusal

- **WHEN** the command exits non-zero
- **THEN** the installation refuses with `safix::install_ssh_key_command_failed`, naming the program and the exit status
