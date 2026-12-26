## ADDED Requirements

### Requirement: An RSA recipient is at least 2048 bits

An `ssh-rsa` recipient whose modulus is under 2048 bits SHALL be refused with `safix::rsa_recipient_too_small`, naming its size, wherever a recipient is taken, before any file or commit changes.

#### Scenario: A 1024-bit RSA key is refused

- **WHEN** `safix adduser carol <ssh-rsa key of 1024 bits> --yes` runs
- **THEN** it is refused with `safix::rsa_recipient_too_small`, the message says `1024-bit RSA key`, and the head commit is unchanged
