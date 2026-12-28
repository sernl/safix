# secret-installation

## ADDED Requirements

### Requirement: What reaches a disk outside the store's filesystem is stated

Wherever the documentation says that an installed value is kept out of a disk or of swap, it SHALL say that hibernation writes the store to the resume device whatever filesystem the store is on, and that a snapshot of a virtual machine's memory and a kernel crash dump hold it in the same way.
It SHALL name as remedies `security.protectKernelImage` or the `nohibernate` kernel parameter, and a resume device encrypted with a key that is not on the disk.

#### Scenario: The threat model names hibernation

- **WHEN** a reader looks up where installed values are on a NixOS host
- **THEN** the page limits the promise about disks and swap to a host that does not hibernate, and names the remedies

#### Scenario: A hibernation image holds a ramfs store

- **WHEN** a machine that installed a value into its ramfs store hibernates to an unencrypted swap device
- **THEN** the value is found by reading that device, where it was not found before

### Requirement: A host that can hibernate in plaintext is warned

The NixOS module SHALL warn when it installs a value that outlives the boot and the configuration can write a hibernation image to a device not known to be encrypted.
The warning SHALL name the device, the remedies and `safix.installer.acceptHibernation`, which silences it.

#### Scenario: An EFI host with a swap partition

- **WHEN** a configuration boots with systemd-boot, declares an unencrypted swap device and installs a value
- **THEN** evaluation warns, naming the device

#### Scenario: A resume device without EFI

- **WHEN** a configuration boots with GRUB from a BIOS, sets `boot.resumeDevice` and installs a value
- **THEN** evaluation warns, naming the device

#### Scenario: The exposure is acknowledged

- **WHEN** the configuration sets `safix.installer.acceptHibernation`
- **THEN** evaluation does not warn

### Requirement: A host that cannot hibernate in plaintext is not warned

The NixOS module SHALL NOT warn about hibernation where the kernel or systemd would refuse it, or where every device the image could go to is encrypted with a random key or is a declared LUKS volume with no key file.

#### Scenario: The kernel refuses

- **WHEN** the kernel parameters hold `nohibernate`, as `security.protectKernelImage` and ZFS set it, or `hibernate=no` or `lockdown=`
- **THEN** evaluation does not warn

#### Scenario: systemd refuses

- **WHEN** `sleep.conf` or masked targets leave no operation that hibernates
- **THEN** evaluation does not warn

#### Scenario: There is nowhere to write an image

- **WHEN** the configuration declares no swap or zram swap alone, is a container, or boots without EFI and names no resume device
- **THEN** evaluation does not warn

#### Scenario: The image would be encrypted

- **WHEN** the only swap device is encrypted with a random key, or it or the filesystem under the swap file is a LUKS volume with no key file
- **THEN** evaluation does not warn

### Requirement: Bootloader-phase secrets exist before the boot loader is installed

Secrets marked `neededFor = "bootloader"` SHALL be installed into a separate root-owned memory store immediately before the program that installs the boot loader runs, for every action that installs it and whichever boot loader is configured.
A host with no such secret SHALL run NixOS's own program unchanged.

#### Scenario: The first switch

- **WHEN** a host first switches to a configuration whose `boot.initrd.secrets` or GRUB password file names a bootloader-phase secret
- **THEN** the switch succeeds and the boot partition holds the value

#### Scenario: A rotated value

- **WHEN** a host switches to a configuration with a new value for the secret
- **THEN** the boot partition holds the new value after that switch

#### Scenario: A rollback

- **WHEN** a host switches back to an earlier generation
- **THEN** the boot partition holds the value that generation was built with

#### Scenario: A new root

- **WHEN** a new root is entered as `nixos-install` enters it and its configuration is installed for the next boot
- **THEN** its boot partition holds the value

### Requirement: The bootloader phase fails closed and leaves nothing behind

Where the installation of a bootloader-phase secret fails, the boot loader's program SHALL NOT run and the switch SHALL fail.
The store and its link SHALL be removed when the boot loader's program has ended, however it ended and not before, and the stores of the other phases SHALL NOT be changed.
A store that cannot be removed SHALL fail the switch, naming where it is.

#### Scenario: The next boot's configuration does not disturb the running one

- **WHEN** a configuration is installed with `switch-to-configuration boot`
- **THEN** the boot partition holds its value, and the running system's activation-phase store is unchanged
- **AND** the bootloader-phase store no longer exists

#### Scenario: A failed installation

- **WHEN** the identity cannot be read at the switch
- **THEN** the switch fails saying the boot loader was not touched, and no file on the boot partition has changed

#### Scenario: A signal

- **WHEN** the program that installs the boot loader is sent SIGTERM while the boot loader is being installed
- **THEN** the boot loader still reads the value, and afterwards the store is removed and the program ends in failure

#### Scenario: A store that stays

- **WHEN** the store cannot be removed
- **THEN** the switch fails naming the directory

### Requirement: An initrd's copy does not outlive the initrd

Evaluation SHALL refuse a `boot.initrd.secrets` destination under `/run` whose source is a bootloader-phase secret, and one under the link of any phase's store or the mount of the bootloader store whatever its source, because an initrd's `/run` becomes the booted system's.
It SHALL warn where the initrd identity is embedded at a path under `/run`.

#### Scenario: The value is read in the initrd and gone after it

- **WHEN** a machine boots an initrd the boot loader wrote a bootloader-phase secret into, at a destination outside `/run`
- **THEN** a unit in the initrd reads the value
- **AND** the booted system holds it nowhere but on the boot partition, and the next switch succeeds

#### Scenario: An SSH host key named by its path on the host

- **WHEN** `boot.initrd.network.ssh.hostKeys` names a bootloader-phase secret's path as a string
- **THEN** evaluation fails, naming the destination and saying to give it one of its own

### Requirement: Specialisations share the bootloader-phase secrets

A configuration and each of its specialisations SHALL have the same bootloader-phase secrets, and evaluation SHALL refuse a difference naming the specialisation, because the boot entries of all of them are written from one store.

#### Scenario: A specialisation with another value

- **WHEN** a specialisation gives a bootloader-phase secret another source, or adds or drops one
- **THEN** evaluation fails naming the specialisation

#### Scenario: A specialisation that inherits them

- **WHEN** a specialisation changes nothing about them
- **THEN** evaluation does not refuse it

### Requirement: What a bootloader-phase entry cannot do is refused

Evaluation SHALL refuse `restartUnits` and `reloadUnits` on a bootloader-phase entry, and the phase in a container, and SHALL warn about those hooks on an initrd-phase entry.

#### Scenario: A hook that never runs

- **WHEN** a bootloader-phase entry names `restartUnits`
- **THEN** evaluation fails naming the entry

### Requirement: A value the boot loader copies is accepted as such

An entry marked `neededFor = "bootloader"` without `acceptUnencryptedBoot`, and any other entry with it, SHALL be refused, in the nix declarations, in `safix.toml` by both resolvers, and in a configuration's explicit imports and converted secrets.
A bootloader-phase entry whose path is outside its store SHALL be refused at evaluation.
`acceptUnencryptedBoot` SHALL be projected only where it is set.

#### Scenario: No acceptance

- **WHEN** a declaration sets the bootloader phase alone
- **THEN** it is refused, stating that the boot loader writes the value to the boot partition

#### Scenario: An acceptance on another phase

- **WHEN** a declaration sets `acceptUnencryptedBoot` with the activation phase
- **THEN** it is refused, stating which phase takes it

#### Scenario: A link outside the store

- **WHEN** a bootloader-phase entry sets a path of its own outside the store
- **THEN** evaluation fails naming the entry and the path

### Requirement: A boot loader source of a later phase is warned about

The NixOS module SHALL warn when `boot.initrd.secrets`, or a GRUB user's password file, names the path of an entry of another phase, naming the entry and `neededFor = "bootloader"`.

#### Scenario: An activation-phase source

- **WHEN** a configuration's `boot.initrd.secrets` names an activation-phase entry's path
- **THEN** evaluation warns that the value is missing on the first switch and late after a rotation

## MODIFIED Requirements

### Requirement: Early-user secrets are refused on nix-darwin

A nix-darwin configuration declaring an entry of any phase but services SHALL fail evaluation with this package's own message, because nix-darwin sets no user password from a file, has no initrd, installs no boot loader, and has no activation step another can be ordered after.

#### Scenario: neededForUsers is refused by name

- **WHEN** a nix-darwin configuration resolves an entry with `neededFor` set to `users`, `activation`, `initrd` or `bootloader`
- **THEN** evaluation fails naming the entry and stating why the phase has no use there
