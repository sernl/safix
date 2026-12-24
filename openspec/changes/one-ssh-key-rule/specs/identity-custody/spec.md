## ADDED Requirements

### Requirement: One rule decides the SSH keys offered for every format

The SSH private keys offered to decrypt SHALL be the same for a SOPS file and a raw age file: the keys `SAFIX_AGE_SSH_KEY_PATHS` names where it is set, none where it is set and empty, otherwise the key `SOPS_AGE_SSH_PRIVATE_KEY_FILE` names, otherwise `~/.ssh/id_ed25519` and `~/.ssh/id_rsa` that exist.
No sops child SHALL find an identity safix did not offer it.

#### Scenario: The default key opens both formats

- **GIVEN** a SOPS file and a raw age file encrypted only to the SSH recipient of `~/.ssh/id_ed25519`
- **WHEN** `safix get` reads each with no variable set
- **THEN** both values are printed

#### Scenario: An empty list offers no SSH key

- **WHEN** `SAFIX_AGE_SSH_KEY_PATHS` is set and empty
- **THEN** neither file is read

#### Scenario: A named key is offered for both formats

- **WHEN** the key is moved out of `~/.ssh` and `SAFIX_AGE_SSH_KEY_PATHS` names it
- **THEN** both values are printed
