## ADDED Requirements

### Requirement: A minted age identity is the kind asked for

An age identity minted by `keygen` or `init` SHALL be the kind the operator asked for: hybrid X25519 + ML-KEM-768 with `--hybrid`, and classic X25519 without it, whichever `age-keygen` is run.
The kind SHALL be requested by name from every `age-keygen` that accepts the request, and the minted recipient SHALL be read back before anything is appended.
An identity of the other kind SHALL be refused with `safix::keygen_kind_mismatch`, naming both kinds, and SHALL leave nothing in the identity file.

#### Scenario: A plain mint is classic whatever the tool's default

- **WHEN** `keygen --kind age` runs over an `age-keygen` whose unflagged default is hybrid
- **THEN** it asks for a classic identity by name
- **AND** the appended identity is `AGE-SECRET-KEY-1…` and its recipient is not hybrid

#### Scenario: A hybrid mint is asked for by name

- **WHEN** `keygen --kind age --hybrid` runs
- **THEN** it asks for a hybrid identity by name
- **AND** the appended identity is `AGE-SECRET-KEY-PQ-1…`

#### Scenario: A tool that cannot honour the request is refused

- **WHEN** the `age-keygen` run mints a classic identity where a hybrid one was asked for, or a hybrid one where a classic one was asked for
- **THEN** the mint is refused with `safix::keygen_kind_mismatch`, naming the kind asked for and the kind minted
- **AND** nothing is appended to the identity file

### Requirement: Activation key generation mints a classic identity by name

An absent key file minted at activation under `safix.identity.generateKey` SHALL be a classic X25519 identity, asked of `age-keygen` by name wherever its help names `-pq`.
Its recipient SHALL be read back before the key file is installed, and any other kind SHALL fail the step, naming the tool and the kind, and install nothing.

#### Scenario: An age-keygen whose default is hybrid is asked for classic

- **WHEN** the activation mints with an `age-keygen` whose unflagged default is a hybrid identity
- **THEN** it passes `-pq=false`
- **AND** the installed key file holds a classic X25519 identity

#### Scenario: An age-keygen that mints hybrid regardless is refused

- **WHEN** the `age-keygen` mints a hybrid identity although classic was asked for
- **THEN** the step fails naming that `age-keygen` and the hybrid post-quantum kind it minted
- **AND** no private key is printed, no key file is installed, and no scratch directory is left beside it
