## ADDED Requirements

### Requirement: RSA host keys are derived only when asked for

`safix.identity.deriveHostKeyTypes` SHALL choose, in order, the host key types the system-scope identity is derived from, and SHALL default to `[ "ed25519" ]`.
With `"rsa"` named, an RSA host key SHALL be derived after or before the ed25519 one in the order given, and SHALL be handed to sops and age as an SSH identity rather than converted.

#### Scenario: The default derives the ed25519 host key alone

- **WHEN** a host declares both an ed25519 and an RSA host key and leaves `deriveHostKeyTypes` unset
- **THEN** the derived host identities are the ed25519 key's path alone

#### Scenario: RSA is derived once named

- **WHEN** the same host sets `deriveHostKeyTypes = [ "ed25519" "rsa" ]`
- **THEN** the derived host identities are the ed25519 key's path and then the RSA key's

#### Scenario: The order is the list's

- **WHEN** it sets `deriveHostKeyTypes = [ "rsa" "ed25519" ]`
- **THEN** the RSA key's path comes first
