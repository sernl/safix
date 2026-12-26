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

### Requirement: Identities are offered one kind at a time in a declared order

A run SHALL offer the identities it finds one kind at a time, each kind to a sops or age child of its own, in the order `SAFIX_IDENTITY_ORDER` names, by default `file`, `plugin`, `ssh`, `pgp`, and SHALL stop at the first child that opens the file.
A kind left out of the order SHALL NOT be offered.
A value that is not a comma-separated list of those kinds, each named at most once, SHALL be refused as `safix::identity_order_invalid` before anything is decrypted.

#### Scenario: A file identity opens the file before a plugin is run

- **GIVEN** an identity file holding a plugin identity ahead of a software identity that opens the file
- **WHEN** `safix get` reads a value from a SOPS file or a raw age file
- **THEN** the value is printed
- **AND** the plugin is never run

#### Scenario: An order naming one kind offers it alone

- **WHEN** `SAFIX_IDENTITY_ORDER=plugin` and the plugin cannot open the file
- **THEN** the plugin is run
- **AND** the read fails and prints nothing

#### Scenario: An invalid order is refused

- **WHEN** `SAFIX_IDENTITY_ORDER` is `file,file`, `file,card` or `file,,ssh`
- **THEN** the run is refused as `safix::identity_order_invalid`, naming what is wrong
- **AND** nothing is written to standard output

#### Scenario: fix re-wraps with a file identity before a plugin is run

- **GIVEN** an identity file holding a plugin identity ahead of a software identity that opens a SOPS file
- **AND** a recipient taken out of that file's audience
- **WHEN** `safix fix --yes` re-wraps the file and replaces its data key, one file at a time or fanned out
- **THEN** it succeeds
- **AND** the plugin is never run

#### Scenario: fix offers the next kind only when no offered identity opened the file

- **WHEN** `SAFIX_IDENTITY_ORDER=plugin` and the plugin cannot open the file `safix fix --yes` re-wraps
- **THEN** the plugin is run
- **AND** `fix` exits with the sops status 128 and says that no identity it offered opens the file, naming what it offered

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

### Requirement: One age identity file is offered, and the default is looked for in a fixed order

The age identity file offered SHALL be the one `SOPS_AGE_KEY_FILE` names, otherwise the one `SAFIX_AGE_KEY_FILE` names, otherwise the first that exists of `sops/age/keys.txt` under `$XDG_CONFIG_HOME` where that is set, and under `~/.config` and then, on macOS, `~/Library/Application Support` where it is not.
Where `SAFIX_AGE_KEY_FILE` is unset, a minted identity SHALL be appended to that default where one exists, and otherwise written to the first of those places.

#### Scenario: The macOS default of standalone sops

- **GIVEN** macOS, `XDG_CONFIG_HOME` unset, and an identity file under `~/Library/Application Support` alone
- **WHEN** a file is read or an identity is minted
- **THEN** that file is offered, and the minted identity is appended to it

### Requirement: A passphrase-encrypted identity file is unlocked at a terminal only

An age identity file encrypted with a passphrase SHALL be unlocked by asking for the passphrase on the terminal without echo, at most once per run, and its identities SHALL be kept in memory and never written to a file.
Without a terminal the run SHALL be refused as `safix::identity_passphrase_needs_terminal` before anything is decrypted, and SHALL NOT read the passphrase from standard input.
safix SHALL NOT append an identity to such a file.

#### Scenario: The file opens a value at a terminal

- **WHEN** `safix get` reads a value with a passphrase-encrypted identity file and the passphrase is typed at the prompt
- **THEN** the value is printed
- **AND** the prompt appeared once and the passphrase was not echoed
- **AND** no file holds the passphrase or a plain identity afterwards

#### Scenario: A wrong passphrase is refused

- **WHEN** a wrong passphrase is typed
- **THEN** the run is refused as `safix::identity_passphrase_rejected`, naming the file, and prints nothing

#### Scenario: No terminal is a refusal

- **WHEN** the run has no terminal and the passphrase arrives on standard input
- **THEN** the run is refused saying there is no terminal to ask on

#### Scenario: keygen does not append to it

- **WHEN** `safix keygen --kind age` runs with such a file as the identity file
- **THEN** it is refused as `safix::identity_file_encrypted` and the file is unchanged
