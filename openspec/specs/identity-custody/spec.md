# identity-custody Specification

## Purpose

Create and retain usable private identities through upstream cryptographic tools, with independently verified encrypted recovery.

## Requirements

### Requirement: New keys use conservative supported profiles

Key generation SHALL default to native age and SHALL offer an expiring GnuPG certification/encryption profile using Ed25519 and cv25519. Safix SHALL NOT offer obsolete algorithms for new identities. GnuPG passphrases SHALL be handled by upstream pinentry, never command arguments or environment variables. Only public recipients and custody instructions SHALL be displayed.

#### Scenario: A person creates a GnuPG identity
- **WHEN** a person requests the GnuPG profile
- **THEN** the protected local keyring contains an expiring certification primary and encryption subkey
- **AND** the output provides the full public fingerprint and declaration instruction

### Requirement: Private custody cannot depend on itself for recovery

Backup SHALL require an independent recovery recipient and verify decryption using an identity sharing no private component with the backed-up keys. It SHALL account for every private-key file, refusing unlisted components that cannot be completely recovered.

#### Scenario: A circular backup is refused
- **WHEN** the only backup recipient belongs to the identity being backed up
- **THEN** backup refuses without publishing a recovery artifact

#### Scenario: A GnuPG recovery artifact is incomplete
- **WHEN** an export lacks a local private primary or any private subkey
- **THEN** backup refuses without publishing an artifact advertised as a complete recovery

#### Scenario: Different certificates share a recovery component
- **WHEN** the source and proposed recovery certificates have different fingerprints but share a private encryption keygrip
- **THEN** backup refuses without publishing a recovery artifact

#### Scenario: A private component lacks its public certificate
- **WHEN** the managed keyring contains a private-key file absent from its public certificate inventory
- **THEN** backup refuses rather than silently omitting that component
- **AND** restore refuses to overwrite that private component even though no existing certificate names it

### Requirement: Private identities stay in protected locations, and restore never overwrites one

Unencrypted private identities SHALL remain outside repositories and the Nix store in owner-protected locations. Restore SHALL refuse to overwrite an existing private identity. Compatible existing keys MAY be imported without changing their algorithms.

#### Scenario: Recovery is demonstrated
- **WHEN** an independently encrypted backup is restored into an empty protected identity location
- **THEN** the restored identity decrypts the original ciphertext

#### Scenario: A different certificate aliases an existing private component
- **WHEN** a GnuPG restore would reuse a private keygrip already present in the target home
- **THEN** restore refuses before importing
- **AND** the existing private component files remain unchanged

### Requirement: Hybrid age identities are a supported opt-in profile

Key generation SHALL offer a hybrid X25519 + ML-KEM-768 age identity as an opt-in profile beside the native X25519 default.
An age identity file holding `AGE-SECRET-KEY-PQ-1…` identities, alone or beside `AGE-SECRET-KEY-1…` identities, SHALL be accepted by backup, restore and the recovery separation check, which SHALL derive each identity's recipient through the upstream `age-keygen`.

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
