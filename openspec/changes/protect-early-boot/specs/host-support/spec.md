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

#### Scenario: A machine cannot receive an early entry

- **WHEN** a project grants an early entry to a machine with no suitable boot identity
- **THEN** `check` names the machine, the entry and how to correct its recipients or identity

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
