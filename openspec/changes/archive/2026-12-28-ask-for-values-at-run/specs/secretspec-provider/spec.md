## ADDED Requirements

### Requirement: The endpoint refuses an entry nothing stores

A read of an entry declared `stored = false`, by convention or by reference, SHALL be answered with an error saying that `safix run` asks for it, and SHALL NOT be answered `not_found`.

#### Scenario: An unstored entry is read

- **WHEN** `provider.get` names `OTP`, declared `stored = false`
- **THEN** the response is an error naming `safix::entry_not_stored`, and nothing is decrypted
