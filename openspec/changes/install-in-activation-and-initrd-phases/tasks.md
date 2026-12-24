# Tasks

## 1. The phases

- [x] 1.1 Replace `neededForUsers` with `neededFor` at every layer, with the manifest refusing outputs of two phases in one manifest and a home scope refusing any phase but services.
  Verify `cargo test -j 2 -p safix-core --locked --lib install`.
- [x] 1.2 Install the activation phase in `safixInstallActivationSecrets`, ordered after `specialfs`, the identity generator and `afterActivation`, under both activation mechanisms.
- [x] 1.3 Install the initrd phase in a systemd initrd unit with its own identity, remove the store when the unit stops at the switch to the root filesystem, and refuse an initrd identity in the store, in `boot.initrd.systemd.contents`, or embedded without `acceptUnencryptedIdentity`.
- [x] 1.4 Hold the activation phase, the initrd phase and the initrd store's removal on a booted NixOS host in `safix-installer-phases-vm`, and the activation and users phases on a booted Finix host in `safix-finix-vm`.

## 2. Documentation

- [x] 2.1 State each phase, the initrd identity and what embedding it exposes, in the profile options, the threat model and the guides.
- [x] 2.2 Verify `openspec validate install-in-activation-and-initrd-phases --strict`.

## 3. The retired name

- [x] 3.1 Refuse `neededForUsers` on an entry, in a nix declaration and as `needed_for_users` in `safix.toml`, naming `neededFor = "users"`.
  Verify the `retiredNeededForUsers` row of `safix-installer-ordering`, the `needed_for_users` row of `cargo test -j 3 -p safix-core --locked --lib declaration_file`, and `cargo test -j 3 -p safix --locked --test declaration_file`.
- [x] 3.2 Copy the initrd installer, its programs and its documents into the initrd by name, and refuse an initrd document outside the Nix store.
  Found by `safix-installer-phases-vm`: the first boot into the initrd configuration failed with the installer binary absent from the initrd.
