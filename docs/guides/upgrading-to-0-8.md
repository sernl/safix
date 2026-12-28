---
title: "Upgrading to 0.8"
---

## What this page does

This page takes a repository on safix 0.7.0 to 0.8.0, in order, with the edit or command of each step and what you should see.
Most repositories need steps 1 and 2 alone.
The other steps each begin with the case they are for.
No encrypted file has to be rewritten, and identities you hold keep working.

If you are on an earlier release, follow [Upgrading to 0.7](upgrading-to-0-7.md) first.

## Step 1: look at the recipient policy

Do this if you accept declarations written by others.
Up to 0.7.0 a note could hold a disguised line break and so add lines to `.sops.yaml`, a recipient among them.

```console
$ safix check
$ git diff --stat -- .sops.yaml
$ grep -nE '&|^ *- age1|^ *- ssh-' .sops.yaml
```

Every anchor the last command prints should be somebody or something you declared.
If one is not, remove the note it came from, update, run `safix fix`, and replace every value of the files whose rule named it, because whoever holds that key can read what git already holds.

## Step 2: update the flake input and the command together

```nix
safix.url = "github:sernl/safix/v0.8.0";
```

```console
$ nix flake update safix
$ nix profile install github:sernl/safix/v0.8.0#safix
$ safix --version
safix 0.8.0
$ safix check
```

Update the command on every machine that runs safix against this repository, including CI runners.
A project with a `safix.toml` and no Nix updates the command alone.

These refusals can appear at evaluation:

| The message says | Do this |
| --- | --- |
| A note or a storage root holds a line break or a control character | Retype it; a note may still span lines |
| A mapping is called `gitlab`, `heroku`, `vercel` or `cloudflare-worker` | Rename the mapping |
| A `<target>-to-safix` or `two-way` mapping names a generator's public output | Use `safix-to-<target>` or `backup` |
| A `boot.initrd.secrets` destination lies under a safix store | Give it a path of its own in the initrd, as in step 4 |

If `safix check` reports `safix::check::unclaimed_value` for a public output, an earlier `safix set` or pull stored a copy nothing reads; run the command the finding prints.

## Step 3: read the hibernation warning

This step is for a NixOS host that warns about hibernation.
Such a host can write its memory, the installed values included, to a device that is not encrypted.

- If the host never needs to hibernate, set `security.protectKernelImage = true`.
- If it does, encrypt the resume device with a key that is not on the disk.
- If you accept it, set `safix.installer.acceptHibernation = true`.

## Step 4: move values the boot loader reads

This step is for a host whose `boot.initrd.secrets` or GRUB password file reads a value safix installs.
The host warns about each such entry.

Declare the entry for the boot loader, and accept that its value then lies on the boot partition:

```nix
flake.safix.users.alice.private.initrd-host-key = {
  neededFor = "bootloader";
  acceptUnencryptedBoot = true;
};
```

Give the file a path of its own inside the initrd:

```nix
boot.initrd.network.ssh.hostKeys = [ "/etc/ssh/initrd_host_key" ];
boot.initrd.secrets."/etc/ssh/initrd_host_key" =
  lib.mkForce config.safix.secrets.initrd-host-key.path;
```

[Templates and services](templates-and-services.md) has the whole sample.

## Step 5: check a vault

This step is for a repository with `flake.safix.vault`.
No 0.7.0 command could write into a vault; 0.8.0 can, and the vault's file names do not change.

```console
$ safix check
$ safix fix
```

`check` may now report a recipient that changed while it could not see it, and `fix` repairs it.
`fix` refuses to move a document that holds a value nothing declares, or a value that differs from the one the vault holds, and names it; settle each and run it again.
Code that reads `flake.safix.lib.audiences` finds it keyed by the vault's file names, as `placements` is.

## Step 6: update code that uses safix-core

Set the dependency to the 0.8.0 tag and follow the compiler:

- Add arms for the new variants to a match on `Code`.
- Fill in the new public fields where you build a `Placement`, `Audience`, `GovernedFiles`, `ContractEntry`, `access::log::Record`, `Error::ValueMissing` or a type of the `install` manifest.

## After the upgrade

Nothing below is needed to run 0.8.0.

- [Recovery keys](recovery-keys.md): a key in a safe that opens chosen entries.
- [Handing secrets to a process](process-delivery.md): asking for a value when a command starts, and reading one your team keeps elsewhere.
- [Certificates and keys](certificates-and-keys.md): the parts of one certificate bundle in the form each program reads.
- [Unattended hosts](unattended-hosts.md): declaring a host before it has a key.

## Going back to 0.7.0

Move the flake input and the command back together and remove declarations that use an option 0.8.0 added.
An encrypted file 0.8.0 wrote opens with 0.7.0, given an identity in its audience.
With a vault, 0.7.0 again refuses every write.
