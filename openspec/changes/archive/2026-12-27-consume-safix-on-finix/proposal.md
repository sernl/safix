# Proposal

## Why

sops-nix publishes `finixModules.sops` for Finix, a NixOS-shaped system whose init is finit.
safix had no module for it.

## What Changes

- `finixModules.safix` and `finixModules.default`, one value, from `modules/consume/finix.nix`.
- It declares the shared binding, entry, template and identity options, `installer.useTmpfs` and `installer.afterActivation`, and installs through Finix activation steps only: `safixInstallUsersSecrets` before `users`, `safixInstallActivationSecrets`, and `safixInstallSecrets` after `users`.
- `restartUnits`, `reloadUnits` and `neededFor = "initrd"` are refused at evaluation.
- The flake gains a check-only input, `finix`, pinned to the revision sops-nix tests against, and the check `safix-finix-vm`.

## Impact

- `modules/consume/finix.nix`, `flake.nix`, `flake.lock`, `modules/flake/checks/installer-phases-vm.nix`.
- `docs/reference/profile-options.md`, `docs/guides/templates-and-services.md`.
