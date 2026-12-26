## MODIFIED Requirements

### Requirement: Early-user secrets precede user creation

Secrets marked `neededFor = "users"` SHALL be installed in a separate root-owned store before user creation in either supported activation mechanism. Normal secrets SHALL remain after user creation. User-scope early secrets, non-root early ownership and modes granting group or other access SHALL be refused.

#### Scenario: A user's password file exists before account creation
- **WHEN** a system creates a user from an early secret
- **THEN** that secret is readable at its declared path before the user-creation step executes

### Requirement: Early-user secrets are refused on nix-darwin

A nix-darwin configuration declaring an entry of any phase but services SHALL fail evaluation with this package's own message, because nix-darwin sets no user password from a file, has no initrd, and has no activation step another can be ordered after.

#### Scenario: neededForUsers is refused by name

- **WHEN** a nix-darwin configuration resolves an entry with `neededFor` set to `users`, `activation` or `initrd`
- **THEN** evaluation fails naming the entry and stating why the phase has no use there

## ADDED Requirements

### Requirement: Activation-phase secrets precede the steps that wait for them

Secrets marked `neededFor = "activation"` SHALL be installed by the activation step `safixInstallActivationSecrets` into a separate root-owned store, under either activation mechanism, before any activation step that names it among its dependencies.

#### Scenario: An activation step reads its secret

- **WHEN** an activation step ordered after `safixInstallActivationSecrets` reads an activation-phase secret at boot
- **THEN** it reads the decrypted value, root-owned with mode 0400

### Requirement: Initrd-phase secrets are installed in the initrd and leave nothing behind

Secrets marked `neededFor = "initrd"` SHALL be installed in the systemd initrd, before `cryptsetup-pre.target` and `local-fs-pre.target`, decrypted with the initrd identity alone, into a memory store that SHALL be emptied and unmounted before the switch to the root filesystem.
An initrd identity in the Nix store, or embedded in the initrd without `safix.initrd.acceptUnencryptedIdentity`, SHALL be refused at evaluation.

#### Scenario: A value reaches the initrd and not the system

- **WHEN** a host with an initrd-phase entry and an embedded initrd identity boots
- **THEN** an initrd unit ordered after the installer reads the value from a ramfs store
- **AND** after the switch to the root filesystem neither the store, its link nor the identity exists

#### Scenario: An embedded identity needs explicit acceptance

- **WHEN** a configuration sets `safix.initrd.identity.embedFrom` without `safix.initrd.acceptUnencryptedIdentity`
- **THEN** evaluation fails stating that the initrd lies unencrypted on most machines

### Requirement: The retired neededForUsers is refused naming its replacement

A configuration, a nix declaration or a `safix.toml` declaration that sets `neededForUsers` or `needed_for_users` SHALL fail evaluation or parsing with a message naming `neededFor = "users"` (or `needed_for = "users"`), rather than with an unknown-option error.

#### Scenario: A 0.6 configuration is told the new name

- **WHEN** an entry sets `neededForUsers = true`
- **THEN** evaluation fails with a message naming the entry and `neededFor = "users"`

#### Scenario: A 0.6 safix.toml is told the new name

- **WHEN** a declaration in `safix.toml` sets `needed_for_users = true`
- **THEN** parsing refuses the field by name, stating that `needed_for = "users"` replaced it
