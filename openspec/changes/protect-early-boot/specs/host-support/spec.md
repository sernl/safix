## ADDED Requirements

### Requirement: Report and enforce the requested boot protection

Before writing anything, `host setup` SHALL report the image builder, whether the machine can seal and unseal a credential with its TPM and the requested protection.
It SHALL refuse TPM protection if that operation fails.
`host status` SHALL report boot protection separately from deployment status and identify installed kernels whose images are absent or out of date.

#### Scenario: No TPM at setup

- **WHEN** a machine without a TPM requests a sealed identity
- **THEN** setup reports the missing TPM and leaves the installation and boot images unchanged

#### Scenario: An installed kernel is missing its image

- **WHEN** one installed kernel lacks a current image while another has one
- **THEN** status identifies the affected kernel and does not report all images as current

### Requirement: Associate the machine with a declared boot identity

Optional `installer.initrd_identity` (flake: `installer.initrdIdentity`) SHALL name an enrolled subject without granting access.
Resolution SHALL refuse the machine itself, its ordinary recipient under another name and reuse of one protected identity across machines.
Setup and status SHALL compare the installed identity with that subject's recipient when declared.
Existing plaintext installations SHALL work without this association.

#### Scenario: An entry omits the declared boot identity

- **WHEN** the project grants an initrd entry to a machine but not to its associated boot identity
- **THEN** `check` names the machine, entry and missing grant without changing the audience

#### Scenario: An ordinary identity doubles as the boot identity

- **WHEN** a second subject names the machine's ordinary recipient and the machine selects it as its boot identity
- **THEN** the declaration is refused in both formats

#### Scenario: No association was declared

- **WHEN** a project has no boot identity association
- **THEN** the absence of an association alone does not cause `check` to fail

### Requirement: Keep a working boot path across image changes

On Debian 13 and Ubuntu 24.04 and 26.04, installing, refreshing or rolling back an early value SHALL preserve a bootable previous image through failure.
An EFI system partition at `/boot` SHALL be acceptable for sealed images but not for an unencrypted identity.
Removal SHALL leave the ordinary disk passphrase usable.

#### Scenario: An update fails

- **WHEN** a kernel update or a deployment cannot build or publish a usable image
- **THEN** the previous kernel and image still open the encrypted root with their previously enrolled key

#### Scenario: A protected installation is removed

- **WHEN** `host remove` completes and the machine reboots
- **THEN** the normal disk passphrase prompt remains available and the new image contains no safix identity

### Requirement: Connect initramfs-tools to encrypted disks

On initramfs-tools, early setup SHALL install a keyscript at `/lib/cryptsetup/scripts/safix` and show how to use it without changing `/etc/crypttab`.
It SHALL read only a plain entry name from the third field and ask for a passphrase when that name is invalid or the key is missing, empty or unreadable.
Status SHALL identify by line number any reference without a matching early entry.

#### Scenario: A disk still uses the script at removal

- **WHEN** an active crypttab row names the script during removal
- **THEN** removal reports that the script remains and the next boot requests a passphrase

#### Scenario: No disk uses the script at removal

- **WHEN** no active crypttab row names the script during removal
- **THEN** removal deletes it and the disk can still request its passphrase
