# Tasks

## 1. Hibernation

- [x] 1.1 Correct the threat model, the guides, the reference, the option descriptions and the code comment, naming the remedies, snapshots of a virtual machine's memory and crash dumps.
- [x] 1.2 Warn from the NixOS module where the configuration can write an image in plaintext, silenced by `safix.installer.acceptHibernation`.
- [x] 1.3 Hold which hosts are warned with `safix-installer-hibernation`.
- [x] 1.4 Observe an installed value in a real hibernation image with `safix-hibernation-vm`.

## 2. The bootloader phase

- [x] 2.1 Add the phase and `acceptUnencryptedBoot` to the nix declarations, `safix.toml` in both resolvers, the schema and the manifest.
- [x] 2.2 Install the phase's store before `system.build.installBootLoader`, refuse to go on after a failure, and remove the store afterwards.
- [x] 2.3 Refuse an entry with no acceptance, an acceptance on another phase, a path outside the store, and the phase at home scope, on nix-darwin and on Finix.
- [x] 2.4 Warn where `boot.initrd.secrets` or a GRUB password file names a value of another phase.
- [x] 2.5 Hold the refusals, the warnings and the wrapping with `safix-installer-bootloader`, `safix-subjects`, `safix-darwin-module` and the declaration-file checks.
- [x] 2.6 Observe the fault and the fix on booted machines with `safix-installer-bootloader-vm` and `safix-installer-bootloader-grub-vm`.
  Returning the boot loader's definition unwrapped was observed to fail the first switch to a bootloader-phase entry.
  Recorded, not observed: `nixos-install` itself, an initrd SSH server reading the key, and boot loaders other than systemd-boot and GRUB.
- [x] 2.7 Document the phase in the guide, with a sample a snippet check compares, and in the reference.

- [x] 2.8 Refuse a destination in the initrd that its `/run` would carry into the booted system, and boot the written initrd in `safix-installer-bootloader-vm`.
- [x] 2.9 Refuse a specialisation whose bootloader-phase entries differ, hooks that never act, and a container.
- [x] 2.10 Take `acceptUnencryptedBoot` on `safix.convertedSecrets`.
- [x] 2.11 Keep the store until the boot loader has ended whatever signal arrives, and fail where it cannot be removed.

## 3. Verification

- [x] 3.1 Verify `cargo clippy --workspace --all-targets --locked -- --deny warnings` and the declaration-file and installer tests.
- [x] 3.2 Verify `openspec validate install-before-the-boot-loader --strict`.
