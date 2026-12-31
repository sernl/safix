---
title: "What works where"
---

## Choose where the value should appear

Use a **machine** installation for a service that starts before anyone logs in, a **personal** installation for one account or **repository only** for a command or CI job.
A Debian server can run a machine installation without Nix while an operator on a Mac manages the same repository.
The two machines need not use the same installer.

| Start with | What reads the declarations | What installs the values |
| --- | --- | --- |
| [Linux without Nix](../guides/servers-without-nix.md) | `safix.toml`, or a bundle built elsewhere from a flake | systemd or OpenRC at boot, or systemd at login |
| [macOS without Nix](../guides/macs-without-nix.md) | `safix.toml`, or a bundle built elsewhere from a flake | A launchd daemon at boot or an agent at login |
| [NixOS](../tutorials/first-secret.md) | A flake with Nix declarations or `safix.toml` | Activation scripts or systemd units |
| [nix-darwin](../guides/nix-darwin.md) | The same flake forms | Activation and a launchd daemon |
| [home-manager](../../README.md#home-manager) | The same flake forms | A personal activation on Linux or macOS |
| [System Manager](../guides/system-manager.md) | The same flake forms | System units on a Linux distribution with systemd |
| [Repository only](../tutorials/first-secret-without-nix.md) | `safix.toml`, or a flake with Nix installed | No service or permanent store |

Having Nix installed does not require you to use a module.
Choose one installer per store, not both a module and `safix host` for the same paths.
[Finix](profile-options.md#finix) uses activation scripts for services, user creation and activation, not the NixOS initrd or boot loader.

## Work in a checkout

**Yes** means the command works in a checkout on that kind of machine, not that the installer runs the command.
For example, the server receiving an encrypted bundle needs neither the operator's checkout nor the operator's identity.

| Task | NixOS | nix-darwin | home-manager | System Manager | Linux without Nix | macOS without Nix | Repository only |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [Store and share values](declaration-file.md#custody) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Generate and validate](../guides/generators.md) | Yes | Yes | Yes | Yes | [Local tools](../guides/generators.md#the-sandbox) | [Local tools](../guides/generators.md#the-sandbox) | Yes |
| [Rotate on demand](../guides/rotating-secrets.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Schedule rotation](../guides/rotating-secrets.md#the-workstation-timer) | [Personal job](#rotation-and-temporary-files) | [Personal job](#rotation-and-temporary-files) | Yes | [Personal job](#rotation-and-temporary-files) | [User timer or own scheduler](#rotation-and-temporary-files) | [Login agent](#rotation-and-temporary-files) | [Own scheduler](#rotation-and-temporary-files) |
| [Sync with another store](cli/password-managers.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Run a process with variables or files](../guides/process-delivery.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Use a separate vault](../guides/vault.md) | Yes | Yes | Yes | Yes | [Git checkout](../guides/vault.md) | [Git checkout](../guides/vault.md) | Yes |
| [Merge encrypted changes](../guides/merging.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Sign and verify files](../guides/signing.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Prepare or send a bundle](cli/hosts.md#bundle) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |

A sync target still needs its own client and account, and some clients support only reading or only writing.
The clan bridge specifically reads a clan flake, so it needs Nix even on a machine that normally uses `safix.toml`.

## Install and change values

Here each column describes the installer itself.
A link to another column points to the installer to use instead.

| Task | NixOS | nix-darwin | home-manager | System Manager | Linux without Nix | macOS without Nix | Repository only |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Install for a service at boot | Yes | Yes | [Use a machine installer](#choose-where-the-value-should-appear) | Yes | Yes | Yes | [Deploy to a host](cli/hosts.md#deploy) |
| Install for one account | [home-manager](../../README.md#home-manager) | [home-manager](../../README.md#home-manager) | Yes | [home-manager](../../README.md#home-manager) | [systemd user manager](../guides/servers-without-nix.md#one-person) | [Login agent](../guides/macs-without-nix.md#install-for-one-account) | [One process](../guides/process-delivery.md) |
| Render [templates](profile-options.md#templates) and place links or copies | Yes | Yes | Yes | Yes | Yes | Yes | [Process files only](../guides/process-delivery.md) |
| [Extract certificates and keys](../guides/certificates-and-keys.md) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| [Refuse unsigned or older files](../guides/signing.md) | [When building](../guides/signing.md#builds-with-nix) | [When building](../guides/signing.md#builds-with-nix) | [When building](../guides/signing.md#builds-with-nix) | [When building](../guides/signing.md#builds-with-nix) | [Installing and booting](../guides/signing.md#sign-an-installation-plan) | [Installing and booting](../guides/signing.md#sign-an-installation-plan) | [Every read](../guides/signing.md) |
| Restart changed consumers | Yes | [Launchd labels](profile-options.md#hooks-and-owners) | Yes | Yes | [Service names](../guides/servers-without-nix.md#service-access-on-fedora-and-alpine) | [Launchd labels](../guides/macs-without-nix.md) | [No service](#switches-and-running-programs) |
| Reload instead of restart | Yes | [No reload](profile-options.md#hooks-and-owners) | [Linux only](#switches-and-running-programs) | Yes | [If supported by service](#switches-and-running-programs) | [No reload](#switches-and-running-programs) | [No service](#switches-and-running-programs) |
| Install before user creation | Yes | [No password file](../guides/nix-darwin.md#where-safix-differs-from-sops-nix-here) | [No user creation](#choose-where-the-value-should-appear) | [Requires userborn](../guides/system-manager.md#differences-from-nixos) | [Early store](../guides/servers-without-nix.md#early-boot) | [No Linux phases](../guides/macs-without-nix.md) | [No boot](#choose-where-the-value-should-appear) |
| Install for an activation step | Yes | [Fixed order](../guides/nix-darwin.md#where-safix-differs-from-sops-nix-here) | [Personal store only](#choose-where-the-value-should-appear) | [Use a unit](../guides/system-manager.md#differences-from-nixos) | [Early store](../guides/servers-without-nix.md#early-boot) | [No Linux phases](../guides/macs-without-nix.md) | [No activation](#choose-where-the-value-should-appear) |
| Supply the initrd or boot loader | Yes | [No Linux boot](../guides/nix-darwin.md#what-differs-from-nixos) | [No boot control](#choose-where-the-value-should-appear) | [Distribution owns boot](../guides/system-manager.md#differences-from-nixos) | [Required tools and risks](../guides/servers-without-nix.md#early-boot) | [No Linux boot](../guides/macs-without-nix.md) | [No boot](#choose-where-the-value-should-appear) |
| Remove installed values | [Disable and switch](#switches-and-running-programs) | [Disable and switch](../guides/nix-darwin.md#removing-the-module) | [Disable and switch](#switches-and-running-programs) | [Disable and switch](../guides/system-manager.md#remove-the-installation) | [Remove](../guides/servers-without-nix.md#retire-the-server) | [Remove](../guides/macs-without-nix.md#undo-a-deployment) | [No store](#switches-and-running-programs) |
| Roll back | [Switch back](#switches-and-running-programs) | [Switch back](#switches-and-running-programs) | [Switch back](#switches-and-running-programs) | [Reapply configuration](#switches-and-running-programs) | [Previous bundle](cli/hosts.md#host) | [Previous bundle](cli/hosts.md#host) | [Git history](#switches-and-running-programs) |

## Rotation and temporary files

Rotation changes a working tree and commits as a person.
System modules install values but do not own that checkout, Git identity or decryption key.
Use [home-manager](profile-options.md#scheduled-rotation) on Linux or macOS, or [host setup for one account](cli/hosts.md#host) with `--rotate`.
On OpenRC or with just a repository, run `safix rotate --due --yes` in the checkout from your own scheduler.
No scheduler pushes the commits for you.

On a Mac, have an administrator mount the [private tmpfs](../guides/macs-without-nix.md#install-for-one-account) before scheduling generators that need temporary files.
`safix` also uses it for interactive staging, including file delivery to a process.
Accepting temporary plaintext on disk is separate from choosing a disk-backed personal store.
On Linux, a normal session tmpfs can use swap even when the system store cannot.

## Switches and running programs

A restart or reload applies to an existing installation when the value changes.
Order the service after installation at boot; on launchd, which has neither dependency ordering nor a reload verb, wait for the file and request a restart by label.
An OpenRC service needs its own reload action to support reloading.

Stop consumers before removal.
For a module, disable installation and switch once with the module still imported before dropping the import.
If you turned off automatic systemd unit switching in home-manager on Linux, run `safix install --retire --user` as that user after the switch.
For a host installation, remove the personal and machine installations separately.
Neither operation revokes a key or erases a value already read by a program.

To roll back a module, activate the previous configuration with the identity that can read its files.
For a standalone installation, use the previous bundle on the destination.
A repository alone has no live store to restore: review the older Git revision before applying it.
Restoring ciphertext does not change a password at the service that issued it.
