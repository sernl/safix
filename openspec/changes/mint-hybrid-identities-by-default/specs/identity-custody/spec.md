## RENAMED Requirements

- FROM: `### Requirement: Hybrid age identities are a supported opt-in profile`
- TO: `### Requirement: Hybrid age identities are the default profile`

## MODIFIED Requirements

### Requirement: Hybrid age identities are the default profile

Key generation SHALL mint a hybrid X25519 + ML-KEM-768 age identity by default and SHALL offer a classic X25519 identity on request.
An age identity file holding `AGE-SECRET-KEY-PQ-1…` identities, alone or beside `AGE-SECRET-KEY-1…` identities, SHALL be accepted by backup, restore and the recovery separation check, which SHALL derive each identity's recipient through the upstream `age-keygen`.
An identity minted before this default SHALL NOT be changed.

#### Scenario: A mixed identity file is backed up and restored

- **GIVEN** a managed age identity file holding one X25519 identity and one hybrid identity
- **WHEN** it is backed up to an independent recovery recipient and restored into an empty protected location
- **THEN** the backup's recipient roster names both public recipients
- **AND** the restored file decrypts a file wrapped only to the hybrid recipient

#### Scenario: A hybrid recovery recipient is independent

- **WHEN** the recovery recipient offered to backup is a hybrid recipient whose identity shares nothing with the backed-up file
- **THEN** backup accepts it and verifies decryption with that identity

#### Scenario: An unrecognised private line is still refused

- **WHEN** the identity file holds a non-comment line that is neither an `AGE-SECRET-KEY-1…` nor an `AGE-SECRET-KEY-PQ-1…` identity
- **THEN** backup refuses without publishing an artifact

#### Scenario: Onboarding runs end to end over a hybrid identity

- **WHEN** `safix init --from .env --yes`, `safix import .env --delete-source --yes` and `safix run --all` run with no identity yet
- **THEN** the identity minted is `AGE-SECRET-KEY-PQ-1…`
- **AND** the run delivers every imported value

## ADDED Requirements

### Requirement: A raw age audience mixing hybrid and classic recipients is refused before anything is written

A raw age file whose declared audience holds both hybrid and classic recipients SHALL be refused as `safix::raw_age_recipients_mixed`, naming a classic identity and a SOPS format as the remedies, before `fix` writes the policy or any file and before any write encrypts it.

#### Scenario: A hybrid person beside a machine in a raw age audience

- **WHEN** a raw age file's audience holds a hybrid recipient and an SSH recipient and `safix fix --yes` runs
- **THEN** it is refused as `safix::raw_age_recipients_mixed`, naming `safix keygen --kind age --classic` and a SOPS format
- **AND** the raw age file, `.sops.yaml` and the commit history are unchanged

### Requirement: A minted age identity is hybrid unless classic is asked for

An age identity minted by `keygen` or `init` SHALL be the kind the operator asked for: classic X25519 with `--classic`, and hybrid X25519 + ML-KEM-768 otherwise, whichever `age-keygen` is run.
The kind SHALL be requested by name from every `age-keygen` that accepts the request, and the minted recipient SHALL be read back before anything is appended.
An identity of the other kind SHALL be refused with `safix::keygen_kind_mismatch`, naming both kinds, and SHALL leave nothing in the identity file.

#### Scenario: A plain mint is hybrid whatever the tool's default

- **WHEN** `keygen --kind age` runs over an `age-keygen` whose unflagged default is classic
- **THEN** it asks for a hybrid identity by name
- **AND** the appended identity is `AGE-SECRET-KEY-PQ-1…`

#### Scenario: A classic mint is asked for by name

- **WHEN** `keygen --kind age --classic` runs
- **THEN** it asks for a classic identity by name
- **AND** the appended identity is `AGE-SECRET-KEY-1…` and its recipient is not hybrid

#### Scenario: A tool that cannot honour the request is refused

- **WHEN** the `age-keygen` run mints a classic identity where a hybrid one was asked for, or a hybrid one where a classic one was asked for
- **THEN** the mint is refused with `safix::keygen_kind_mismatch`, naming the kind asked for and the kind minted
- **AND** nothing is appended to the identity file

### Requirement: Activation key generation mints the declared kind by name

An absent key file minted at activation under `safix.identity.generateKey` SHALL be the kind `safix.identity.generateKeyKind` names, hybrid by default, asked of `age-keygen` by name wherever its help names `-pq`.
Its recipient SHALL be read back before the key file is installed, and any other kind SHALL fail the step, naming the tool and the kind, and install nothing.

#### Scenario: The default asks for a hybrid identity

- **WHEN** the activation mints with `generateKeyKind` left at its default
- **THEN** it passes `-pq=true`
- **AND** the installed key file holds a hybrid identity

#### Scenario: An age-keygen that mints the other kind is refused

- **WHEN** the `age-keygen` mints a kind other than the one asked for
- **THEN** the step fails naming that `age-keygen` and the kind it minted
- **AND** no private key is printed, no key file is installed, and no scratch directory is left beside it

## REMOVED Requirements

### Requirement: A minted age identity is the kind asked for

**Reason**: A plain mint is now hybrid; replaced by "A minted age identity is hybrid unless classic is asked for".

**Migration**: Pass `--classic` where a classic X25519 identity is wanted.

### Requirement: Activation key generation mints a classic identity by name

**Reason**: The kind is now declared; replaced by "Activation key generation mints the declared kind by name".

**Migration**: Set `safix.identity.generateKeyKind = "classic"` to keep minting classic identities.
