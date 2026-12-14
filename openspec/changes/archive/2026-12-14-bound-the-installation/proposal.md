# Proposal

## Why

Every path that runs `safix install` waited for it without a bound.
On NixOS the installer unit runs before `sysinit.target`, so an installation that waits on a prompt nobody can answer, such as a key agent asking for a passphrase, held boot forever; under a switch it held `switch-to-configuration` forever.
The home-manager unit and activation and the nix-darwin activation and launchd job had the same gap.

## What Changes

- A new option, `safix.installer.timeout`, default 300 seconds, `null` for no bound, declared at every scope.
- Every install script ends in `safix install` under coreutils `timeout`: SIGTERM at the bound, SIGKILL ten seconds later.
  The NixOS units and activation scripts, the home-manager unit and activation, and the nix-darwin activation and launchd job all run those scripts, so one mechanism bounds them all.
- A stopped installation exits non-zero and prints a line naming the option and stating that the store holds its previous generation, or the new one whole.
- `checks.x86_64-linux.safix-installer-vm` drills the bound firing on a booted host: a stand-in installer that sleeps, a five-second bound, a failed switch, and the previous generation still published.
- `checks.safix-installer-refusals` and `checks.safix-darwin-module` read the default bound off the NixOS and nix-darwin install scripts.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-installation`: an installation is bounded, and a stopped one keeps the previous generation.

## Impact

- `modules/consume/common.nix`, `installer.nix`, `home.nix` and `darwin.nix`.
- `modules/flake/checks/installer-vm.nix`, `installer.nix` and `darwin.nix`.
- `docs/reference/profile-options.md`, `docs/guides/nix-darwin.md` and `docs/guides/unattended-hosts.md`.
- A host whose installation legitimately takes longer than five minutes must raise the option or set it to `null`.
- Not observed: the bound firing under home-manager or on nix-darwin; those scripts carry the same helper, and the darwin one is read structurally.
