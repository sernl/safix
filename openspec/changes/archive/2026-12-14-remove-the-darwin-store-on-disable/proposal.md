# Proposal

## Why

Setting `safix.enable = false` on a nix-darwin host stopped the installer, but the tmpfs store, the `/run/safix` link, the host identity copy `age-keys.txt` and the log stayed behind until the person removed them by hand.
The host identity copy is a private key, and it outlived the module that put it there.

## What Changes

- While the module is imported and disabled, every activation runs a removal after nix-darwin's `launchd` fragment.
- It deletes the host identity copy first, then every generation in the store, then unmounts the store and removes its directory, the `/run/safix` link and `/var/log/safix-install-secrets.log`; it unloads and deletes the launchd plist if nix-darwin left it.
- When macOS will not unmount the store, the store is left empty and the one command that finishes it is printed.
- `checks.safix-darwin-module` reads the removal from a disabled and an enabled evaluation; a new `checks.safix-darwin-removal` runs shellcheck over it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-consumption`: a disabled nix-darwin profile removes what an enabled one installed.

## Impact

- `modules/consume/darwin.nix` and `modules/flake/checks/darwin.nix`.
- `docs/guides/nix-darwin.md` and the nix-darwin runbook.
- Not observed on a Mac: whether `umount` succeeds during activation, and the removal's output.
