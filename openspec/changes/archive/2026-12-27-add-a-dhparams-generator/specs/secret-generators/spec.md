## ADDED Requirements

### Requirement: A dhparams generator writes checked Diffie-Hellman parameters

A typed generator of type `dhparams` SHALL write a PKCS#3 `DH PARAMETERS` PEM, either an RFC 7919 group named by `group` or a fresh safe prime of `bits` when `group` is `generated`.
The parameters SHALL be checked against the declaration before anything is written.

#### Scenario: A named group is the published one

- **WHEN** an entry declares `type = "dhparams"` with `group = "ffdhe2048"` and `safix generate` runs
- **THEN** the stored value is the RFC 7919 `ffdhe2048` parameters

#### Scenario: A generated group asks for a prime of the declared size

- **WHEN** an entry declares `group = "generated"` with `bits = 2048`
- **THEN** `openssl` is run as `openssl dhparam -outform PEM 2048`, with nothing secret in its arguments

#### Scenario: Parameters of the wrong size are refused

- **WHEN** the tool returns parameters whose prime is not of the declared size
- **THEN** the run is refused with `safix::typed_generator_mismatch`
- **AND** nothing is written or committed
