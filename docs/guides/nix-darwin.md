---
title: "nix-darwin"
---

## What you will have

This page shows you how to install safix secrets on a Mac managed by nix-darwin.
At the end, the Mac decrypts with its own host key, a launchd daemon reads one entry, and you know which of the NixOS guarantees hold on darwin and which do not.

## What differs from NixOS

The declarations, the binding and the entry options are the NixOS module's.
What changes is the store, when it is filled, and what a hook can do.

| | NixOS | nix-darwin |
| --- | --- | --- |
| Store | ramfs, or tmpfs with `noswap` | tmpfs, which can be swapped |
| Swap | never paged out; [hibernation](../concepts/threat-model.md#hibernation-and-copies-of-memory) writes the store to the resume device | possible, to swap files macOS encrypts |
| Installed at | activation and every boot, before ordinary services | activation, and every boot by a launchd daemon running beside the others |
| `restartUnits` | systemd units | launchd labels |
| `reloadUnits` | systemd units | refused |
| `neededFor = "users"` | before user creation | refused |
| `neededFor = "activation"` | during activation, before the steps that wait for it | refused |
| `neededFor = "initrd"` | in the systemd initrd | refused |
| `neededFor = "bootloader"` | before the boot loader is installed | refused |
| `delivery = "copy"` | a regular file, on the store, ramfs or a `noswap` tmpfs | a regular file, on the store or a tmpfs that honours ownership |
| `identity.sshKeyCommand` | supported | supported |
| `identity.generateKey` | supported, with `<keyFile>.pub` | supported, with `<keyFile>.pub` |
| Owners resolved in | `/etc/passwd`, `/etc/group` | the local directory node |

The store does not survive a restart and safix never writes it to a disk filesystem.
It is not unswappable: macOS offers no memory filesystem that cannot be paged, so under memory pressure a secret's page can reach `/private/var/vm`.
macOS encrypts those files, and safix cannot keep the page out of them.
If that is not acceptable for a value, do not install that value on a Mac.

## Steps

[`examples/nix-darwin/`](../../examples/nix-darwin) is one flake, one Mac called `studio`, and one secret read by a launchd daemon.
[`examples/nixos/`](../../examples/nixos) and [`examples/home-manager/`](../../examples/home-manager) are the same arrangement for NixOS and for home-manager.

### The three files

`secrets.nix` declares alice, the Mac as a machine, and one entry alice holds and grants to the Mac:

```nix title="examples/nix-darwin/secrets.nix"
# Every declaration the nix-darwin example makes: one person, one Mac and one
# entry. `./flake.nix` hands this file to `mkVault`.
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    recipientNote = "alice, example identity, decrypts nothing";

    private.restic-password.restartUnits = [ "org.nixos.restic-backup" ];
    sharedWith.studio.restic-password = { };
  };

  flake.safix.machines.studio = {
    recipient = "age1examplestudio00000000000000000000000000000000000000000000";
    recipientNote = "studio, the age form of its ed25519 host key";
    owner = "alice";
  };
}
```

`restartUnits` names launchd labels, `org.nixos.` followed by the daemon's name, and safix runs `launchctl kickstart -k` on each after the secret changes.
The restart belongs to the entry's declaration: `safix.secrets` is read-only in the Mac's configuration, so setting `restartUnits` there is an evaluation error.

`flake.nix` binds the declarations as `safix.lib` and builds the Mac:

```nix title="examples/nix-darwin/flake.nix"
{
  description = "safix on nix-darwin: one Mac, one secret";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    nix-darwin.url = "github:nix-darwin/nix-darwin/master";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";

    safix.url = "path:../..";
  };

  outputs =
    inputs@{ nix-darwin, safix, ... }:
    {
      # Every `safix` command reads this output.
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      darwinConfigurations.studio = nix-darwin.lib.darwinSystem {
        specialArgs = { inherit inputs; };
        modules = [ ./studio.nix ];
      };
    };
}
```

`studio.nix` imports the module, binds it to the machine, and gives the daemon its secret:

```nix title="examples/nix-darwin/studio.nix"
# The Mac `studio`, as `./flake.nix` builds it.
{ inputs, pkgs, ... }:
{
  imports = [ inputs.safix.darwinModules.safix ];

  nixpkgs.hostPlatform = "aarch64-darwin";
  system.stateVersion = 6;

  safix.flake = inputs.self;
  safix.machine = "studio";

  launchd.daemons.restic-backup = {
    script = ''
      /bin/wait4path /run/safix/restic-password
      exec ${pkgs.restic}/bin/restic --repo /Volumes/backup/restic \
        --password-file /run/safix/restic-password \
        backup /Users/alice/Documents
    '';
    serviceConfig.StartCalendarInterval = [
      {
        Hour = 3;
        Minute = 0;
      }
    ];
  };
}
```

With no identity named, the Mac decrypts with `/etc/ssh/ssh_host_ed25519_key`, the ed25519 host key nix-darwin declares in `services.openssh.hostKeys`.
During activation the secret is installed before launchd loads the daemon.
At boot nix-darwin runs no activation; the daemon `org.nixos.safix-install-secrets` installs while every other daemon starts, and launchd cannot order one after another, so the daemon waits for the file with `/bin/wait4path`.

### Mint alice's identity

Copy the three files into a new directory with `safix.url = "github:sernl/safix";`, and make it a git repository, because nix reads a flake in a git repository from the files git tracks.
Then mint alice's identity:

```console title="examples/nix-darwin/walk.sh#identity"
$ git init && git add .
$ safix keygen --kind age
```

`keygen` prints the new recipient and the path of the identity file; if you already hold an identity, `safix keygen --show` prints its recipient instead.

### Read the Mac's recipient

On the Mac, `ssh-to-age` prints its recipient, read from its SSH host key:

```console
$ ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub
```

nix-darwin's activation generates every key in `services.openssh.hostKeys` whether or not Remote Login is on.
So the key exists once any nix-darwin configuration has been activated on the Mac; on a Mac that has never been activated, activate it once without safix first.

### Write the policy and the value

Put the two recipients in `secrets.nix` in place of the example ones, then write the policy and the value:

```console title="examples/nix-darwin/walk.sh#value"
$ safix fix
$ git add . && git commit -m "studio: declarations and recipient policy"
$ safix set alice restic-password
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

`fix` writes `.sops.yaml` from the recipients.
`set` asks for the value twice with echo off, so it is in no argument and no shell history, then encrypts it into `secrets/safix/shared/alice,studio/secrets.yaml` and commits it.

### Activate

On the Mac, from a clone of the repository:

```console
$ sudo darwin-rebuild switch --flake .#studio
```

Where the repository requires signatures, the build checks each encrypted document and every present public output before activation.
It uses the signers declared in the configuration, not keys the vault supplies.
Anyone who can edit the Mac's configuration controls the Mac, and the build cannot tell if you return to an older signed generation.

The activation prints `installing safix secrets...`, decrypts the value with the Mac's host key, and installs it at `/run/safix/restic-password`.
[Your first secret](../tutorials/first-secret.md) walks the same path for NixOS step by step.

## When it goes wrong

A refusal during activation is printed where it happens, the remaining activation steps run, and the activation then exits non-zero naming safix.
A refusal at boot is in `/var/log/safix-install-secrets.log`.
An installation that runs past [`safix.installer.timeout`](../reference/profile-options.md#safixinstallertimeout), five minutes by default, is stopped and logs a line naming that option; the store keeps its previous generation.

To see the store:

```console
$ mount | grep safix
tmpfs on /private/var/run/safix.d (tmpfs, local, nodev, nosuid, noexec)
$ sudo ls -l /run/safix/
```

## Commands on a Mac

The command works on a Mac as it does on Linux, with one difference.
safix stages plaintext only on a mount it has established is tmpfs or ramfs.
It recognises those by the Linux kernel's filesystem type numbers, so on a Mac it accepts no mount, the installer's own tmpfs and a RAM disk included.
So every verb that stages a value refuses on a Mac unless you pass `--allow-disk-staging`: `edit`, `generate` and `rotate` for a script generator or for the key types `ssh_private_key`, `rsa_private_key`, `jwk_private_key` and `openpgp_private_key`, `enroll`'s proof, `upload --to` for the identity it seeds, and `safix run` when it delivers an entry as a file.
With the flag the staging root is written to disk, usually under `$TMPDIR`, overwritten and removed when the run ends, with the free blocks it used outside what that removal reaches.
`safix run` delivering variables alone, `env`, `get`, `set` and `import` stage nothing.
`safix upload --directory` stages nothing and writes the key straight into the tree it names.

## Where safix differs from sops-nix here

- `neededForUsers`: sops-nix's nix-darwin module accepts it, but nix-darwin sets no password from a file, so nothing would read it; safix's `neededFor = "users"` is refused by evaluation, which names the entry.
  The `activation` and `initrd` phases are refused the same way: nix-darwin has no initrd, and its activation is a fixed sequence no step can be ordered against.
- `reloadUnits`: launchd has no reload; safix's evaluation names the entry and points to `restartUnits`.
- `restartUnits`: safix asks launchd to restart what it names.
  sops-nix's nix-darwin module declares neither `restartUnits` nor `reloadUnits`, so a configuration setting either fails sops-nix's evaluation.

## Removing the module

Set `safix.enable = false;`, keep the module imported, and switch.
Every activation of a generation with the module disabled runs the module's removal, which does the following in order and prints a `safix:` line for each thing it removed:

1. It boots out the daemon `org.nixos.safix-install-secrets` and deletes its plist from `/Library/LaunchDaemons`.
2. It removes the link `/run/safix`.
3. It deletes the host key's age form, `age-keys.txt`, from the store, then every other file in it.
4. It unmounts the store and removes its directory.
   When macOS refuses the unmount, the run prints `safix: finish with: sudo /sbin/umount <mount point> && sudo rmdir <mount point>`, and the store is already empty.
5. It deletes `/var/log/safix-install-secrets.log`.

Once a switch has run the removal, the module can be dropped from the configuration.
Dropping the module without that switch first runs nothing, so the store stays mounted, holding the last generation and the host key in age form, until the Mac restarts or you remove it by hand:

```console
$ sudo /bin/launchctl bootout system/org.nixos.safix-install-secrets
$ sudo rm -f /Library/LaunchDaemons/org.nixos.safix-install-secrets.plist
$ sudo umount /private/var/run/safix.d
$ sudo rmdir /private/var/run/safix.d
$ sudo rm -f /run/safix /var/log/safix-install-secrets.log
```

Whether macOS lets activation unmount the store has not been observed; [First activation on a Mac](runbooks/nix-darwin-first-activation.md) measures it.

## Checking a Mac by hand

No automated check activates a real Mac.
[First activation on a Mac](runbooks/nix-darwin-first-activation.md) is the procedure that does, with throwaway values, and says what to observe at each step.
