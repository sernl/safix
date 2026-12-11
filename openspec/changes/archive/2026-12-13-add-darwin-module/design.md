# Design

## Context

See proposal.md for the gap.
The NixOS system scope is `modules/consume/nixos.nix` plus `modules/consume/installer.nix`; both scopes share `modules/consume/common.nix`, and both emit one manifest schema that `safix install` (`crates/safix-core/src/install.rs`) reads.
On linux the installer mounts ramfs, or tmpfs with `noswap` falling back to ramfs, recognises an existing store from `/proc/self/mountinfo`, resolves owner and group names from `/etc/passwd` and `/etc/group`, and propagates hooks through systemd.
Off linux `mount_memory_backed` refused with `install_mount_failed`.
The user scope already runs on darwin, against `getconf DARWIN_USER_TEMP_DIR`, but its hooks call `systemctl --user`, which darwin does not have.

sops-nix's darwin module (`modules/nix-darwin/default.nix`, `pkgs/sops-install-secrets/darwin.go` at `b18e01c`) is the starting point.
It attaches a 64 MB `hdiutil` RAM device, formats it with `newfs_hfs`, mounts it, and recognises the store by a marker file `sops-nix-secretfs` it writes inside.
It installs from `postActivation` and from a launchd daemon with `RunAtLoad`, accepts `neededForUsers` while documenting that it has no effect, and on darwin writes restart and reload requests to NixOS's activation lists, which nothing on darwin reads.

nix-darwin (`6aeca6d` read; the check pins the `nix-darwin-26.11` branch) builds its activation script in `modules/system/activation-scripts.nix` as a fixed sequence of fragments: `preActivation`, `checks`, `createRun`, `extraActivation`, `groups`, `users`, `applications`, `pam`, `patches`, `openssh`, `etc`, `defaults`, `userDefaults`, `launchd`, `userLaunchd`, …, `postActivation`, then the `/run/current-system` link.
Only those names are spliced; a fragment of any other name is never run.
The script runs under `set -e`.
At boot no activation runs: the `activate-system` daemon only relinks `/run/current-system` and reruns `checks`, `etc` and `keyboard`.
`/run` is a synthetic symlink to `/private/var/run`.
`services.openssh.hostKeys` defaults to the rsa, ecdsa and ed25519 keys under `/etc/ssh`, and the `openssh` fragment generates every declared key that is missing, whether or not `services.openssh.enable` is set.
`launchd.daemons.<name>.command` is wrapped as `/bin/sh -c "/bin/wait4path /nix/store && exec <command>"`, labelled `org.nixos.<name>`.
nix-darwin's users module sets no password from a file.

## Goals / Non-Goals

**Goals:**

- A `darwinModules.{safix,default}` that consumes the same declarations as the NixOS module, at system scope.
- A darwin store whose guarantees are stated exactly, including the ones that do not hold.
- Every option a darwin host cannot honour refused by name, not accepted and dropped.
- Evaluation checks that run on every system, and darwin code paths tested on linux wherever a seam allows.

**Non-Goals:**

- `neededForUsers` on darwin (refused, D-f).
- Ordering daemons after the installer at boot; launchd has no such edge (D-d).
- Consumer-named ordering against another store's activation step (`afterActivation`, `afterUnits`); there is no named step to order against (D-c).
- The user scope's store location on darwin, which this change does not move.
- x86_64-darwin, which the flake does not declare.

## Decisions

### D-a. The darwin store is a tmpfs, recognised by measurement

The installer mounts a tmpfs with the platform's `/sbin/mount_tmpfs -o nodev,nosuid,noexec -s 128m <mount point>`, present since macOS 11 (mount_tmpfs(8), HISTORY); the pinned nixpkgs supports no older macOS.
A store is reused when `statfs` on the mount point reports `f_fstypename` `tmpfs`, `f_mntonname` equal to the canonical mount point, and no `MNT_IGNORE_OWNERSHIP` in `f_flags`.
Otherwise a tmpfs is mounted, and the same test is repeated before anything is written; a mount that exits zero but does not pass it is refused with `install_mount_failed`.
After mounting, the store root is set to `0751` and owned by root and the `keys` group, which darwin does not have, so `0` (`wheel`).

`MNT_IGNORE_OWNERSHIP` is refused because a filesystem mounted with it presents every file as owned by whoever looks, which on a store of per-owner secrets makes each readable by every user.

Alternative rejected: sops-nix's `hdiutil attach ram://` device formatted HFS.
An HFS or APFS volume on a RAM device reports what a disk reports, so recognition falls back to a marker file, and a marker file is evidence only that someone wrote a file: a plain directory on the data volume holding it passes.
`staging.rs` (`memory_backed`) already records the same finding and refuses darwin staging for it.
The device is a fixed reservation, and its backing memory belongs to the user-space disk-image helper and is not returned when a file is deleted, only when the device is detached (Ask Different 452902), so a pruned generation's plaintext stays in the device's blocks until eject.
No source we found states that this memory is wired, so choosing it would not buy an unswappable store either.

Alternative rejected: a directory on the data volume, as the user scope uses.
It survives a reboot and lands on a disk filesystem, which is what a memory store exists to avoid.

### D-b. What the darwin store guarantees, and what it does not

Holds: the store is a memory filesystem; nothing safix writes there reaches a disk filesystem through the filesystem; it does not survive an unmount or a restart; it is mounted `nodev,nosuid,noexec` and honours ownership; its root is `0751`; generations publish and prune exactly as on linux; an existing store is reused only on measurement.

Does not hold: the store is never swappable.
macOS has no memory filesystem that cannot be paged and no `noswap`; under memory pressure the store's pages may be written to the swap files in `/private/var/vm`, which macOS encrypts and documents as always on ("Secure virtual memory is always on", Apple Mac User Guide mh11852).
Any memory image the platform writes for hibernation is likewise outside safix's control.
This is stated in the spec delta, the module's option documentation (`docs/reference/profile-options.md`, darwin section) and the guide.

The `secret-installation` requirement "The secret store is never swappable" is scoped to linux by a MODIFIED delta, and the darwin store gets an ADDED requirement of its own, so no reader of either takes the linux guarantee for a darwin one.

### D-c. Activation position: appended to the `openssh` fragment

The darwin module appends the installer call to `system.activationScripts.openssh.text` with `lib.mkAfter`.
That is the last position after `users` creates accounts (so a manifest's owner names resolve) and after the host-key generation a derived identity reads (so a fresh host's first activation has its key), and before `etc` and `launchd`, so a daemon loaded by the same activation starts with its secrets in place.

A failed install is recorded in a shell variable and raised from `postActivation`, after `launchd`, rather than aborting the `set -e` script between `users` and `etc`, which would leave a half-activated system.
The NixOS step it mirrors does not abort its activation either.

Alternatives rejected: `postActivation`, as sops-nix does, runs after `launchd` has loaded and started the daemons that need the secrets; `extraActivation` runs before user creation; `users.text` runs before host-key generation; a fragment of safix's own name is never spliced.
`afterActivation` and `afterUnits` are not declared on darwin: with no named steps there is nothing to name, and a store whose identity arrives later in the same activation must place it earlier itself.

### D-d. Boot: a launchd daemon, unordered and said to be

`launchd.daemons.safix-install-secrets` (label `org.nixos.safix-install-secrets`) runs the same installer script at load, `KeepAlive = false`, with output to `/var/log/safix-install-secrets.log`.
nix-darwin's `wait4path /nix/store` wrapper is what orders it after the store volume.
launchd has no dependency edge between jobs, so at boot it runs beside, not before, every other daemon; a daemon that needs a secret at start waits for the secret's path, and the guide shows `/bin/wait4path`.
The NixOS requirement "Installed secrets precede ordinary services" therefore does not hold at boot on darwin, and the ADDED requirement says so.

The daemon's plist changes whenever the manifest does, so nix-darwin reloads it during that activation and it installs once more.
A repeat install of unchanged values publishes one more generation, prunes, and restarts nothing; this is accepted rather than adding a boot-only test to the script, whose only evidence would be the store's own presence.

### D-e. Hooks on darwin

`restartUnits` names launchd labels.
The installer runs `/bin/launchctl kickstart -k system/<label>`, or `gui/<uid>/<label>` at user scope, for each changed entry's labels after publication, and a non-zero status is reported, as on linux.
`reloadUnits` is refused: by an evaluation assertion at system scope and, on darwin, at user scope, and by the installer before anything is mounted, since launchd has no reload verb and sending a signal would be a guess about the program.
The NixOS activation lists are not written on darwin; nothing there reads them.

Alternative rejected: mapping reload to `launchctl kill SIGHUP`.
A program that does not expect it dies, and the declaration would read as a reload.

### D-f. `neededForUsers` is refused on nix-darwin

nix-darwin creates users through `dscl` and sets no password from a file, so no step reads a secret before user creation and an early store would be a second store with no reader.
Refusing it names the reason; sops-nix's choice of accepting it with a warning in the option description leaves a declaration that silently does nothing.

### D-g. Host identity

The darwin module derives from the ed25519 entries of `services.openssh.hostKeys`, excluding paths under safix's own roots, when no identity is named and `safix.identity.deriveHostKeys` is on (the default), with no daemon switch consulted because nix-darwin generates declared keys regardless.
A nix-darwin without `services.openssh.hostKeys` falls back to `/etc/ssh/ssh_host_ed25519_key`, the key macOS itself generates.

### D-h. Accounts on darwin

darwin keeps accounts in Open Directory, and `/etc/passwd` lists only a few system accounts, so a user nix-darwin created would be refused as unknown.
The installer asks the local node alone, `/usr/bin/dscl . -read /Users/<name> UniqueID` and `/Groups/<name> PrimaryGroupID`, which preserves the linux rule that no network directory is consulted during activation.
A name containing `/` is not a name and resolves to nothing, so it cannot address another record.
The parser of `dscl`'s answer is a pure function tested on linux; the call itself is tested on darwin.

### D-i. Platform tools by absolute path

`/sbin/mount_tmpfs`, `/usr/bin/dscl` and `/bin/launchctl` live on the sealed system volume, which neither an activation nor a `PATH` can change, so an absolute path there is as fixed as a store path; nixpkgs ships none of them.
No crate is added: `statfs` is `rustix`'s, already a dependency, and the rest are subprocesses.

### D-j. The check input

`nix-darwin` is added as a flake input with `nixpkgs.follows`, read only by `modules/flake/checks/darwin.nix`, and referenced by no output.
It is needed because the installer's position is a position in a text nix-darwin renders and the daemon is a plist nix-darwin builds; evaluating the module alone would test the module against itself.
The evaluation instantiates no darwin build, so the check exists on every system and `gate-guard.nix` needs no entry.
It names the `nix-darwin-26.11` branch, because nix-darwin refuses to evaluate against a nixpkgs of another release; a lock update that moves nixpkgs to the next release reddens the check with nix-darwin's own message until the branch moves with it.

### D-k. Seams for testing darwin paths on linux

`darwin_store_reusable`, `directory_identifier`, `launchd_target`, `kickstart` (taking the `launchctl` program as an argument) and `refuse_reload_hooks` compile under `cfg(any(target_os = "macos", test))` and are unit-tested on linux.
`darwin_store_at` (the `statfs` field reads) and `named_identifier` (the `dscl` call) are tested under `cfg(target_os = "macos")` by the darwin build of `safix-rs-test`, which the macOS runner builds.
The mount itself needs root and is exercised by no automated check.

## Risks / Trade-offs

- [Store pages reach encrypted swap] → Stated (D-b); no remedy exists on the platform.
- [A daemon reads a secret before the boot install finishes] → Stated (D-d); the guide shows waiting on the path.
- [`mount_tmpfs` rejects an option on some macOS version] → The install refuses with `install_mount_failed` naming the path and the exit status; nothing is written to the covered directory.
- [The `statfs` field names in `libc` differ from what was read] → The darwin build fails to compile on the macOS runner rather than misbehaving; the darwin-only test reads `/`'s mounted-on name to prove the field.
- [Repeat install on daemon reload] → Accepted (D-d).
- [The `dscl` call is denied inside a sandboxed darwin nix build] → Only the darwin-only unit test calls it; nix on darwin builds unsandboxed by default and so does the macOS runner.

## Migration Plan

No existing consumer changes.
A home-manager profile on darwin that declared `reloadUnits` now fails evaluation instead of failing after publication for want of `systemctl`; one with `restartUnits` now restarts launchd agents instead of failing.
A nix-darwin host moving from sops-nix's darwin module imports `darwinModules.safix`; secrets arrive under `/run/safix` rather than `/run/secrets`, and `docs/guides/nix-darwin.md` lists what sops-nix accepted there and safix refuses.

## Depends on

Nothing from the sibling changes.
`toml-declarations` may later point the Nix surface at `safix.toml`; this module reads `safix.lib` exactly as the NixOS module does and inherits whatever that change provides.
