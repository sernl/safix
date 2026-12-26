# sops-file-sync Specification

## Purpose

How one value of a SOPS file that safix does not govern is kept in step with a safix entry, leaving the file's recipients, data key and other values as they are.

## Requirements

### Requirement: A SOPS file mapping converges one value of a file safix does not govern

safix SHALL converge each mapping declared under `flake.safix.sopsFile.mappings` with the value at its key path in its file, in the declared mode.
A file inside safix's own storage SHALL be refused at evaluation where its path shows it and at run time however the path is spelled.
safix SHALL NOT create a file and SHALL NOT commit one.

#### Scenario: A push changes one value

- **WHEN** a `safix-to-sops-file` mapping's value differs from safix's
- **THEN** the file decrypts to safix's value at that key path
- **AND** every other value keeps its ciphertext, and the recipients and the wrapped data key are unchanged

#### Scenario: A governed file is refused

- **WHEN** a mapping names a file under safix's storage
- **THEN** the mapping is refused and the file is as it was

### Requirement: A value written to a SOPS file is never left readable

A value SHALL reach `sops` on standard input, and SHALL NOT appear in an argument vector, an environment variable or an unencrypted file.
A write to a key the file's own rules leave unencrypted SHALL be refused before the value is handed to `sops`.
The candidate SHALL be decrypted and compared before it replaces the file.

#### Scenario: The rules exclude the key

- **WHEN** the file's `encrypted_regex` does not match the mapped key
- **THEN** the mapping is refused naming that the value would stay readable, and the file is byte for byte as it was

### Requirement: The two-way memory of a SOPS file mapping is encrypted in the same file

A `two-way` mapping SHALL record a salted, slow hash of its last agreement under the key safix reserves, encrypted, and a declaration naming that key SHALL be refused at evaluation.
No mode SHALL remove a key.

#### Scenario: The record is encrypted

- **WHEN** a two-way mapping converges
- **THEN** the record's key holds ciphertext, and the value appears nowhere in the file
