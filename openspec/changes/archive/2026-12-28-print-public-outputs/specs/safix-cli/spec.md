# safix-cli Specification Delta

## ADDED Requirements

### Requirement: A public output is read from its plaintext file

`safix get` and `safix view` SHALL print a public output's bytes from the plaintext file its placement names, at the vault root when a vault is declared, and SHALL record the access as they do for a secret.

#### Scenario: A minted public output

- **WHEN** a generator has written a public output and `safix get` names it
- **THEN** standard output is the file's bytes, the same `safix run` delivers

#### Scenario: One that was never minted

- **WHEN** its plaintext file is absent or empty
- **THEN** the run refuses with `safix::no_value_yet`, naming that file and `safix generate`
