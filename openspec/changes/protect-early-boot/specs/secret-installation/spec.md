## ADDED Requirements

### Requirement: A protected initrd identity requires the enrolled TPM

The system SHALL seal the dedicated age identity with the machine's TPM 2.0 and verify the credential type before storing or opening it.
Neither the plaintext identity nor the early value SHALL reach disk, swap or diagnostics.
The initrd SHALL use that identity to deliver the early value before the encrypted root opens and retire both before switching roots.

#### Scenario: An encrypted root opens automatically

- **WHEN** NixOS, Debian 13, Ubuntu 24.04 or Ubuntu 26.04 boots with the enrolled TPM on first installation, after a kernel update or after rotation
- **THEN** the early value opens the LUKS root without a prompt
- **AND** a copy of the disk alone reveals neither the identity nor the value

#### Scenario: The credential cannot be trusted or opened

- **WHEN** the TPM disappears, is replaced or is cleared, the credential is missing or damaged, or it uses a host key or an empty key
- **THEN** the console identifies the failure and the ordinary passphrase prompt can still unlock the root
- **AND** no alternative identity is tried

#### Scenario: The board is replaced

- **WHEN** the administrator recovers the machine and explicitly reseals the identity to the replacement TPM
- **THEN** the next boot opens the encrypted root with the new TPM

#### Scenario: A NixOS configuration requests incompatible protections

- **WHEN** a NixOS configuration selects both a sealed identity and plaintext embedding
- **THEN** evaluation names the incompatible settings and how to choose one
