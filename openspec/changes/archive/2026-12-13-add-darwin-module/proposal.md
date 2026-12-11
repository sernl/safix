# Proposal

## Why

safix publishes consumption modules for NixOS and home-manager only, so a nix-darwin system configuration cannot install secrets at system scope, although the `safix` command is built and checked for aarch64-darwin.
The system installer is linux-shaped: it mounts ramfs or a `noswap` tmpfs, refuses every other platform with `install_mount_failed`, resolves owners from `/etc/passwd`, which darwin does not use for its accounts, and propagates hooks through systemd.
The `secret-installation` capability promises a store that is never swappable, a promise darwin cannot keep in any form, so adding the platform means stating exactly what holds there instead.

## What Changes

- A nix-darwin consumption module, `modules/consume/darwin.nix`, published as `darwinModules.safix` and `darwinModules.default`, carrying the shared binding, entry, template, identity and installer options of the NixOS module.
- The darwin system store is a tmpfs mounted by the platform's own `/sbin/mount_tmpfs` at `/run/safix.d`, recognised by `statfs` as a tmpfs mounted at exactly that path and honouring ownership, measured again after mounting before anything is written.
  Its pages may reach the platform's swap files, which macOS encrypts; the spec, the option documentation and a guide say so plainly.
- Installation runs during activation, appended to nix-darwin's `openssh` activation fragment (after user creation and host-key generation, before `etc` and `launchd`), and again at every boot from a launchd daemon `org.nixos.safix-install-secrets`, because nix-darwin runs no activation at boot and the store does not survive one.
  launchd orders nothing, so at boot a daemon needing a secret must wait for its path; the guide shows how.
- Hooks on darwin: `restartUnits` names launchd labels and becomes `launchctl kickstart -k` in the system domain, or the user's gui domain at home scope; `reloadUnits` is refused at evaluation and by the installer, launchd having no reload verb.
- `neededForUsers` is refused at evaluation on nix-darwin, which sets no user password from a file, so nothing would read an early secret.
- The host identity is derived from the ed25519 entries of nix-darwin's `services.openssh.hostKeys`, which its activation generates whether or not the daemon runs.
- Owner and group names resolve in darwin's local directory node through `/usr/bin/dscl .`, keeping the existing rule that no network directory is consulted.
- `nix-darwin` becomes a flake input read only by checks, pinned to the release branch that matches the pinned nixpkgs.
- New evaluation check `safix-darwin-module` and darwin-path unit tests in `install.rs`, some of which run only on the macOS runner.

No existing NixOS or home-manager output changes behaviour on linux.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-installation`: the never-swappable requirement is scoped to linux, and new requirements state the darwin store, its activation and boot installation, its hook semantics and refusals, and the user scope's hooks on darwin.
- `consumer-integration`: the published module entrypoints include `darwinModules.{safix,default}`.

## Impact

- Code: `modules/consume/darwin.nix` (new), `modules/consume/common.nix` (`makeManifest` takes the store type; three option descriptions), `modules/consume/home.nix` (reload refusal on darwin), `flake.nix` (export and check input), `crates/safix-core/src/install.rs` (darwin store, account lookup, launchd propagation, reload refusal).
- Checks: `modules/flake/checks/darwin.nix` (new), `modules/flake/checks/entrypoints.nix` (two more published names).
- Docs: `docs/reference/profile-options.md` (a darwin section), `docs/guides/nix-darwin.md` (new).
- Dependencies: one flake input, `nix-darwin`, used by no output; no new crate.
- Unexercised here: a real activation and boot on a mac, which no machine reachable from this repository's CI can perform; tasks.md states how an owner with a mac verifies it.
