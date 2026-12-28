# Install before the boot loader, and say what hibernation writes

## Why

The threat model promises that on NixOS an installed value is never written to a disk or to swap.
A host that hibernates writes all of memory to its resume device, the ramfs and `noswap` tmpfs stores included, so the promise is false there.

`switch-to-configuration switch` installs the boot loader before it activates the configuration.
A `boot.initrd.secrets` source or a GRUB password file taken from the activation phase is therefore missing on the first switch, which fails it, and after a rotation the boot loader silently copies the old value.

## What changes

- Every statement about where installed values reach says what hibernation, a snapshot of a virtual machine's memory and a crash dump do, and names the remedies.
- The NixOS module warns when the configuration can write a hibernation image in plaintext and safix installs a value; `safix.installer.acceptHibernation` silences it.
- An entry may set `neededFor = "bootloader"`: it is installed into a memory store of its own immediately before the boot loader is installed, and the store is removed once that has run.
- Such an entry must set `acceptUnencryptedBoot`, because the boot loader's installation writes the value to the boot partition.
- `safix.toml` takes both, as `needed_for = "bootloader"` and `accept_unencrypted_boot`.
- The NixOS module warns when `boot.initrd.secrets` or a GRUB password file names a value of another phase.

## Impact

- Affected specs: secret-installation, secret-consumption.
- Nothing is breaking: a repository declaring no bootloader-phase entry projects what it did.
