---
title: "Upgrading to 0.9"
---

## Before you change anything

Start in a clean checkout with safix 0.8.0.
Run these commands in the declaration repository, not inside a separate vault:

```sh
git status --short
safix --version
safix check
```

Keep the previous binary and the last working revision until you have checked the new installation.
If `check` reports drift, review the affected names and recipients before upgrading.
Do not accept a new recipient just to clear a warning.

An unsigned repository needs no conversion, new keys or signing tools.
Keep `revision = "1.0"` in `safix.toml`.

## Check two changes in how declarations are read

**If you use symbolic links**, inspect the path to `safix.toml` and each path in `[project]` `extends`, including directory names.
Both readers now refuse a link anywhere below the repository root, even when it points back into the same repository.
Replace a linked `safix.toml` with the regular declaration file, not a copy of a file from an untrusted target.
For a linked directory, use the actual relative path instead: if `current` points to `config`, change `extends = ["current/project.toml"]` to `extends = ["config/project.toml"]`.
Do this for references inside extended files too, relative to the file containing each reference.
Commit the repairs before moving on.

**If a standalone binary reads `safix.toml`**, `command` and `x509_identity` now use programs on `PATH`, even on a machine with Nix installed.
Install Bash, basic Unix utilities and the commands named in `runtime_inputs` on every machine that generates or rotates these values, including CI.
Use the executable name, not the package name: for example `cat` from `coreutils`.
If the two names differ, [declare both](../reference/declaration-file.md#script-generators) for projects read both ways.
Linux needs bubblewrap and permission to use it; macOS needs `sandbox-exec`.
For `x509_identity` put OpenSSL 3 or 4 before LibreSSL on `PATH`.
Alternatively use the Nix package for the bundled tools.
Check the environment of scheduled jobs separately from your shell.

## Update readers and writers together

**Without Nix**, [verify the release download](verifying-a-release.md) for each platform and replace the binary in the location used by your shell, CI and services.
Keep `sops`, `age`, `age-keygen` and Git available to the CLI.
A project that only reads `safix.toml` needs no flake update.

**With a flake**, change its safix input to `github:sernl/safix/v0.9.1` and update the lock file:

```sh
nix flake update safix
```

Use the actual input name if it is not `safix`.
Review and commit the input and lock file together.
Update the command as well as the module, including any `safix.installer.package` override.
An older installer does not understand the new module's removal options.

**For either project**, run the same checks again:

```sh
safix --version
safix check
git status --short
```

Expect `safix 0.9.1`, no new drift and no change to tracked files just from checking.
Test a normal consumer with the original identity, without printing its value.
If a check fails, keep the old installation serving and resolve the named file or missing tool before switching.

## If you install values with a module

On Linux without a `keys` group, the installer now uses root's group instead of `nogroup` for store directories.
Check access as the service account; grant it the specific entry instead of relying on membership of `nogroup`.

If you set `safix.installer.keepGenerations = 0`, old values now stay in the runtime store until reboot or removal.
Set it to `1` (the default) to keep only the newest generation.

Activate the updated NixOS or home-manager configuration **with the entries still enabled** before relying on automatic removal.
The installer can only identify files it has recorded.
When retiring the installation later, stop its consumers, disable safix, switch, check the old paths and only then remove the import.
An open file can outlive its path.

If you already enabled home-manager rotation on a Mac, review the checkout, identity and [schedule](../reference/profile-options.md#scheduled-rotation) before switching: the option now installs a launchd agent.
A schedule launchd cannot express is refused.
On either platform, activation warns if a scheduled generator cannot run, and enables the job all the same.
On a Mac, use the [private tmpfs](macs-without-nix.md#install-for-one-account) instead of accepting temporary plaintext on disk.

## Optional changes after the upgrade

- [Sign secret files](signing.md) only after every reader has upgraded and you have independently checked the existing files and recipients.
- [Merge encrypted changes](merging.md) by entry instead of selecting a whole side of a Git conflict.
- [Declare machines, services, groups and generators](../reference/declaration-file.md) in `safix.toml` and [use a separate vault](vault.md) without Nix.
  Older readers reject the new tables.
- Install values on [Linux](servers-without-nix.md) or [macOS](macs-without-nix.md) without Nix, or use [System Manager](system-manager.md) for a Linux system managed with Nix outside NixOS.

Before adopting any of these, you can return to the previous binary and matching flake revision together.
After adoption, do not let an older writer bypass a signing policy or overwrite a file whose declarations it cannot read.
