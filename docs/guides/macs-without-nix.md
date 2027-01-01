---
title: "A Mac without Nix"
---

## Install for the machine

For your own account you can [install with Homebrew](install-homebrew.md).
For the machine install the [verified release](verifying-a-release.md), `age`, `age-keygen` and `sops` in a stable directory under administrator control.
Do not give a root daemon a PATH containing software another account can replace.
Verify the downloaded executables first, then put standalone copies in the machine tool directory.
Do not link to Homebrew: its prefix and sometimes `/usr/local/bin` belong to a login account.

```sh
sudo install -d -o root -g wheel -m 755 /private/var/db/safix-tools/bin
sudo install -o root -g wheel -m 755 safix age age-keygen sops /private/var/db/safix-tools/bin/
export PATH="/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin"
```

Use the absolute path to the installed copy with `sudo` if sudo resets PATH.
Setup records the machine tools and refuses a replacement path or a directory another account can write.

On the Mac, create a launch daemon and a machine identity.

```sh
sudo safix host setup studio --generate-key
```

Back up `/var/db/safix/identity.txt` securely.
Only its printed public recipient goes into your [project](../tutorials/first-secret-without-nix.md).
Add the machine and grant it a value, merging the entry into your existing profile.

```toml
[machines.studio]
recipient = "age1…"

[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["studio"] }
```

For [signed projects](signing.md#sign-an-installation-plan), check that the Mac has OpenSSH with `ssh-keygen -Y verify` before setup.
After committing the declaration, run `safix sign --roster` to approve the recipient before running `safix fix`.
Review `safix sign --machine studio` before building the bundle.

Commit the declaration, run `safix fix --yes` and commit any resulting policy changes.
For a new value use `safix set alice token` and enter it at the prompt.
Build a bundle on the operator's machine and transfer the directory over an authenticated connection.

```sh
safix bundle studio --output ./studio-bundle
```

On the Mac, install only bundles from a trusted administrator.
The installer can run identity commands and change files and services as root.
For a signed bundle run `sudo safix host trust --from ./studio-bundle` first.
Compare the identity and fingerprints with `safix trust --show` on your trusted workstation.
If you choose to install immediately, skip the update below.
The launch daemon checks the accepted bundle offline at each boot.

```sh
sudo safix host update --from ./studio-bundle
sudo safix host status
sudo launchctl print system/org.safix.install
```

`/var/run/safix/token` points into the current generation on a 128 MiB tmpfs.
The store disappears at shutdown and the daemon installs it again at boot.
The macOS check unloads and reloads the launchd job, but does not reboot the Mac.
Before relying on unattended startup, reboot your Mac and verify that the consuming service can open its file before anyone logs in.
macOS may page memory to encrypted swap.
Launchd does not guarantee ordering between independent daemons: consumers must wait for the path or fail closed and retry.
Use launchd labels in `restart_units`; launchd has no generic reload operation.
The Linux early boot phases are not available.

## Deploy from a flake

If your project already declares Alice in Nix, use the following instead of the TOML above.
In the module that declares `flake.safix`, set the recipient to the public key from setup.

```nix
{
  flake.safix.machines.studio = {
    recipient = "age1…";
  };
  flake.safix.users.alice.private.token = { };
  flake.safix.users.alice.sharedWith.studio.token = { };
}
```

Run the same commands from the flake on the operator's machine.
Only that machine needs Nix; send a bundle, not a flake checkout.
Use [machine settings](../reference/declarations.md#machine-installation) for the target, not local profile options.
Do not run the host installer and a Nix module against the same system store.

## Install for one account

Ask an administrator to mount a separate private tmpfs for the local account `alice`.

```sh
sudo safix host setup --user-store alice
```

The administrator's daemon remounts it at every boot.
The store is `/private/var/run/safix-user-UID/safix`, where `UID` is the number printed by `id -u` as Alice.
The parent must be a tmpfs owned by that account with mode `0700`.
Without it setup refuses unless Alice explicitly chooses `--allow-disk-store`, which writes values under her temporary directory on disk.

In Alice's graphical login session, with her existing identity available without prompts, run:

```sh
safix host setup alice --user
```

Use `safix bundle alice --user --output ./alice-bundle` on the operator's machine, then `safix host update --user --from ./alice-bundle` as Alice.
Pin `--machine studio` on both setup and bundle if using machine overrides.
For a signed project review `safix sign --user alice`, adding `--machine studio` for those overrides.
Before the first update, Alice must independently confirm `safix host trust --user --from ./alice-bundle`.
The login agent checks her private installation record, not the system daemon's.
The login agent reinstalls the selected bundle at login.
To check rotation daily, add `--rotate /absolute/path/to/clone` at setup.
This runs `safix rotate --due --yes` in the checkout and commits locally without pushing.
Setup checks that generators can run without prompts and that their tools and staging directory are available.
The private tmpfs above also serves as staging for interactive generation and scheduled rotation.
Without it, `--allow-disk-staging` permits temporary plaintext on disk during rotation; `--allow-disk-store` alone does not.

## Undo a deployment

`sudo safix host rollback` reinstalls the previous machine bundle.
For Alice, use `safix host rollback --user` instead.
Stop consumers before removal: an open file can outlive its path, and a process can retain a value in memory.
Run `safix host remove --user` as Alice before `sudo safix host remove --user-store alice` as the administrator.
Remove the machine installation separately with `sudo safix host remove`.
Removal leaves generated identities intact and does not revoke access.
See the [command reference](../reference/cli/hosts.md) for failure and recovery behaviour.
