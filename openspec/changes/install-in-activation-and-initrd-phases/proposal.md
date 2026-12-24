# Proposal

## Why

safix installed values in two phases, before user creation and before services.
An activation step that reads a secret, and an initrd that needs a disk key or an SSH host key, had nowhere to get one.
Clan has `activation` and `partitioning` phases, both decrypted by the operator's command and uploaded in plaintext.

## What Changes

- `neededForUsers` is replaced by `neededFor = "services" | "users" | "activation" | "initrd"` in the Nix options, declarations, `safix.toml` (`needed_for`) and the manifest (`neededFor`); this is breaking.
- The activation phase is installed on the host by the activation step `safixInstallActivationSecrets`, into its own root-only store, under either activation mechanism.
- The initrd phase is installed in the systemd initrd by `safix-install-initrd-secrets.service`, before `cryptsetup-pre.target` and `local-fs-pre.target`, with its own identity (`safix.initrd.identity.keyFile`), and the store is emptied and unmounted before the switch to the root filesystem.
- The initrd identity may be embedded through `boot.initrd.secrets` with `safix.initrd.identity.embedFrom`, only with `safix.initrd.acceptUnencryptedIdentity`; an initrd identity in the Nix store or in `boot.initrd.systemd.contents` is refused.
- Every phase but services needs root ownership and an owner-only mode; a home scope accepts only services; nix-darwin refuses every other phase; Finix refuses initrd.
- Clan's activation phase is not built: it keeps operator-decrypted plaintext on the host's disk, which `docs/concepts/threat-model.md` forbids ("on NixOS they are never written to a disk").
  Clan's partitioning phase is not a host phase, because the host has no identity then; the guide shows `nixos-anywhere --disk-encryption-keys` with `safix get`.

## Impact

- `crates/safix-core/src/install.rs` (`Phase`), `model.rs`, `migrate.rs` (a safix target emits `neededFor = "users"`), `declaration_file/*`.
- `modules/consume/{common,installer,darwin,home,finix}.nix`, `modules/flake/safix/*`.
- `modules/flake/checks/{installer,installer-phases-vm,installer-vm,darwin}.nix`.
- `docs/reference/profile-options.md`, `docs/concepts/threat-model.md`, `docs/guides/templates-and-services.md`, `docs/guides/nix-darwin.md`.
