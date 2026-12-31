# Proposal

## Why

A project without Nix can store, share, generate and sync values and start a process with them.
It cannot declare a machine, a service or a group, and nothing installs a value on a server or a Mac that Nix does not manage: `safix install` takes a manifest that only a Nix module can build.
Six verbs refuse there with `safix::needs_nix`, script generators do not run, and a vault cannot be declared.

On a distribution other than NixOS that does have Nix, only home-manager is served; the system itself is not.

## What Changes

- `safix.toml` declares machines, services, groups, organizations, silo sets, per-host and per-tag overrides, a vault, hooks, extra governed files, script generators, and what a machine installs: paths, units, templates and conversions.
- New verbs install a machine's values on any Linux with systemd or OpenRC and on macOS, at every boot, from a bundle that holds no plaintext: `safix bundle`, `safix deploy` and `safix host`.
- `adduser`, `enroll`, `group`, `rotation` and `upload` work on a `safix.toml`.
- A script generator runs without Nix, in the same sandbox, with tools of the machine.
- A module for System Manager serves distributions where Nix manages services.
- A rule for new work: a capability is finished when it works in each of the kinds of machine below, or its refusal names what the operating system lacks.

## Impact

- `crates/safix-core/src/declaration_file`, `sandbox`, `generate`, `adduser`, `enroll`, `group`, `rotate`, `upload`, `install`, and a new module for bundles and host setup.
- `modules/flake/safix/declaration-file.nix`, which reads the same file, and a new `modules/consume/system-manager.nix`.
- CI gains Debian, Ubuntu, Fedora, Arch and Alpine, and a Mac without Nix.
- **Breaking** (`safix.toml`): the tables above were refused and are now read.
