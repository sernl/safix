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
| Swap | never | possible, to swap files macOS encrypts |
| Installed at | activation and every boot, before ordinary services | activation, and every boot by a launchd daemon running beside the others |
| `restartUnits` | systemd units | launchd labels |
| `reloadUnits` | systemd units | refused |
| `neededForUsers` | before user creation | refused |
| Owners resolved in | `/etc/passwd`, `/etc/group` | the local directory node |

The store does not survive a restart and safix never writes it to a disk filesystem.
It is not unswappable: macOS offers no memory filesystem that cannot be paged, so under memory pressure a secret's page can reach `/private/var/vm`.
macOS encrypts those files, and safix cannot keep the page out of them.
If that is not acceptable for a value, do not install that value on a Mac.

## Steps

1. Enrol the Mac as a machine, with the age form of its host key:

   ```console
   $ ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub
   age1...
   ```

   ```nix
   {
     flake.safix.machines.studio = {
       recipient = "age1...";
       recipientNote = "studio — the age form of its ed25519 host key";
       owner = "alice";
     };
   }
   ```

   nix-darwin generates the keys in `services.openssh.hostKeys` during activation whether or not Remote Login is on, so the key exists on a fresh Mac after its first activation.

2. Import the module into the Mac's configuration and bind it to the machine:

   ```nix
   {
     inputs.safix.url = "github:sernl/safix";

     outputs = { self, nix-darwin, safix, ... }: {
       darwinConfigurations.studio = nix-darwin.lib.darwinSystem {
         modules = [
           safix.darwinModules.safix
           {
             nixpkgs.hostPlatform = "aarch64-darwin";
             system.stateVersion = 6;
             safix.flake = self;
             safix.machine = "studio";
           }
         ];
       };
     };
   }
   ```

   With no identity named, safix derives `/etc/ssh/ssh_host_ed25519_key`.
   `safix.flake = self` reads the `safix.lib` output this flake binds, exactly as a NixOS host does; [Your first secret](../tutorials/first-secret.md) shows that output.

3. Restart a daemon when its secret changes, and have it wait for the secret at boot:

   ```nix
   {
     launchd.daemons.webhook = {
       script = ''
         /bin/wait4path /run/safix/webhook-token
         exec ${pkgs.webhook}/bin/webhook -secret-file /run/safix/webhook-token
       '';
       serviceConfig.RunAtLoad = true;
     };

     safix.secrets.webhook-token.restartUnits = [ "org.nixos.webhook" ];
   }
   ```

   The label is `org.nixos.` followed by the daemon's name.
   During activation the secret is installed before launchd loads the daemon.
   At boot nix-darwin runs no activation; the daemon `org.nixos.safix-install-secrets` installs while every other daemon starts, and launchd has no way to order one after another, so the daemon waits for the file.

4. Activate:

   ```console
   $ sudo darwin-rebuild switch --flake .#studio
   installing safix secrets...
   ```

## When it goes wrong

A refusal during activation is printed where it happens, the remaining activation steps run, and the activation then exits non-zero naming safix.
A refusal at boot is in `/var/log/safix-install-secrets.log`.

To see the store:

```console
$ mount | grep safix
tmpfs on /private/var/run/safix.d (tmpfs, local, nodev, nosuid, noexec)
$ sudo ls -l /run/safix/
```

## Commands on a Mac

The command works on a Mac as it does on Linux, with one difference.
safix stages plaintext only on a mount it has established is tmpfs or ramfs, and it recognises those by the Linux kernel's filesystem type numbers, so on a Mac it accepts no mount, the installer's own tmpfs and a RAM disk included.
So every verb that stages a value refuses on a Mac unless you pass `--allow-disk-staging`: `edit`, `generate` and `rotate` for a script generator or for the key types `ssh_private_key`, `rsa_private_key`, `jwk_private_key` and `openpgp_private_key`, `enroll`'s proof, `upload --to` for the identity it seeds, and `safix run` when it delivers an entry as a file.
With the flag the staging root is written to disk, usually under `$TMPDIR`, overwritten and removed when the run ends, with the free blocks it used outside what that removal reaches.
`safix run` delivering variables alone, `env`, `get`, `set` and `import` stage nothing.
`safix upload --directory` stages nothing and writes the key straight into the tree it names.

## What sops-nix accepted here that safix refuses

- `neededForUsers`: nix-darwin sets no password from a file, so nothing would read it; evaluation names the entry.
- `reloadUnits`: launchd has no reload; evaluation names the entry and points to `restartUnits`.
- A restart hook that nothing reads: sops-nix writes NixOS's activation lists on darwin, which nothing there consumes; safix asks launchd directly.

## Checking a Mac by hand

No automated check activates a real Mac.
After the first `darwin-rebuild switch`, check these:

1. `mount | grep safix.d` shows a tmpfs at `/private/var/run/safix.d` with `nodev, nosuid, noexec`.
2. `sudo stat -f '%Sp %Su:%Sg' /run/safix.d` prints `drwxr-x--x root:wheel`.
3. Each entry under `/run/safix/` has its declared mode and owner.
4. After a restart, `sudo launchctl print system/org.nixos.safix-install-secrets` shows a last exit code of 0, and the store is back.
5. Changing a value and switching restarts the daemon named in its `restartUnits`, which `launchctl print` shows as a new PID.
