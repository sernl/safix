---
title: "System Manager"
---

## Choose the scope

Use [System Manager](https://github.com/numtide/system-manager) when Nix manages systemd services on Debian, Ubuntu or another Linux distribution without NixOS.
For secrets that belong to your login rather than the machine, use the [standalone home-manager example](../../examples/home-manager) instead.
The two scopes have separate stores and identities.
System Manager checks the distribution on each switch; read its support policy before setting `system-manager.allowAnyDistro` on another distribution.

[The example](../../examples/system-manager) backs up `/etc/os-release` to a local restic repository as a temporary systemd user.
It demonstrates password delivery, not an off-machine backup.
Use a test host with Nix, flakes, systemd, sudo and an existing ed25519 SSH host key.
If System Manager already manages the host, add the module and service to its configuration rather than replacing that configuration with this example.

## Declare the host

Copy the example to a new directory outside this repository.
In [flake.nix](../../examples/system-manager/flake.nix), change `path:../..` to `github:sernl/safix` before locking the inputs.
The flake exports `safix.lib` for the commands and `systemConfigs.archive` for the switch.
It pins [System Manager for NixOS 26.11 packages](https://github.com/numtide/system-manager/tree/bb2d31bcb41516e7bdb60c4246283f291946118e) and exposes its matching command as the default package.
For an ARM host, change `x86_64-linux` to `aarch64-linux` in both `flake.nix` and `archive.nix`.

With git configured and safix on your path, start in the copy:

```sh title="examples/system-manager/walk.sh#identity"
git init && git add .
safix keygen --kind age
```

If you already have a safix identity, use `safix keygen --show` instead of generating another.
On the host, run `ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub` and verify the public key belongs to that host.
Replace the example recipients in `secrets.nix` with your public recipient and the host's, respectively.
Never copy a private key into the project.

```nix title="examples/system-manager/secrets.nix"
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    private.restic-password.restartUnits = [ "archive-backup.service" ];
    sharedWith.archive.restic-password = { };
  };

  flake.safix.machines.archive = {
    recipient = "age1examplearchive00000000000000000000000000000000000000000000";
    owner = "alice";
  };
}
```

The grant lets `archive` decrypt the password.
The service gets only a credential, not the host identity or permission to read every installed secret.

```nix title="examples/system-manager/archive.nix"
{
  config,
  inputs,
  pkgs,
  ...
}:
{
  imports = [ inputs.safix.systemManagerModules.safix ];
  nixpkgs.hostPlatform = "x86_64-linux";

  safix.flake = inputs.self;
  safix.machine = "archive";
  safix.identity.sshKeyPaths = [ "/etc/ssh/ssh_host_ed25519_key" ];

  systemd.services.archive-backup = {
    wantedBy = [ "system-manager.target" ];
    after = [ "safix-install-secrets.service" ];
    wants = [ "safix-install-secrets.service" ];
    serviceConfig = {
      Type = "oneshot";
      DynamicUser = true;
      StateDirectory = "archive-backup";
      LoadCredential = [ "password:${config.safix.secrets.restic-password.path}" ];
    };
    path = [ pkgs.restic ];
    script = ''
      export RESTIC_REPOSITORY="$STATE_DIRECTORY/repo"
      export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/password"
      if [ ! -e "$RESTIC_REPOSITORY/config" ]; then restic --no-cache init; fi
      restic --no-cache backup /etc/os-release
    '';
  };
}
```

## Set the password and switch

Enter a new password at the prompt, not on the command line.

```sh title="examples/system-manager/walk.sh#value"
safix fix
git add . && git commit -m "archive: declarations and recipient policy"
safix set alice restic-password
safix check
nix build --no-link .#systemConfigs.archive
```

On `archive`, in a checkout of the resulting commits, run:

```sh
nix run . -- switch --sudo --flake .#archive
systemctl is-active safix-install-secrets.service
systemctl show archive-backup.service -p Result -p ExecMainStatus
```

The installer stays active after it finishes.
The backup is a oneshot: look for `Result=success` and `ExecMainStatus=0`, not a running process.
If installation fails, inspect `journalctl -b -u safix-install-secrets.service` and check the identity path and grant before retrying the switch.
A password change restarts the named unit; change the password accepted by restic as well, since safix cannot change an existing repository's keys for you.

## Ordering and storage

At boot `safix-install-secrets.service` runs before `sysinit.target`.
On a switch System Manager restarts `sysinit-reactivation.target`, which runs the installer again even when no unit file changed.
Use `after` and `wants` as above for a reader that must wait for installation and should restart only when its value changes.
`LoadCredential` fails if its source is absent.
Use `requires` instead of `wants` if any installer failure must block startup, bearing in mind that restarting a required unit can also restart its readers.
For a file read directly by a service, set its `owner`, `group` and `mode` to match an account that exists when the installer runs.
Debian needs no `keys` group.

The default link is `/run/safix`, pointing to a generation on ramfs at `/run/safix.d`.
`safix.installer.useTmpfs` requests a `noswap` tmpfs instead, with ramfs where the kernel cannot disable swap for tmpfs.
Neither protects against hibernation.
System Manager cannot inspect how the distribution protects the resume device at evaluation time, so safix warns unless you set `safix.installer.acceptHibernation`.
Disable hibernation or encrypt its storage before accepting the risk.

## Differences from NixOS

The [profile options](../reference/profile-options.md) apply with these differences:

- Select `safix.machine` or set both `safix.user` and `safix.hostname`; the module does not infer the distribution's hostname.
- The distribution supplies SSH host keys, not the installer.
  You can also set `safix.identity.keyFile` and `safix.identity.generateKey` to create a missing age identity, even before granting the machine any entries.
- `neededFor = "users"` requires `services.userborn.enable = true` and `services.userborn.static = false`.
  The root-only installer runs before `userborn.service` and publishes those entries at `/run/safix-for-users`.
- System Manager does not run NixOS activation scripts, so `neededFor = "activation"`, `safix.installer.afterActivation` and `safix.installer.useSystemdActivation = false` are refused.
  Use a service and `safix.installer.afterUnits` for an early dependency such as a unit that supplies a key.
- System Manager does not build the distribution's initrd or install its boot loader.
  `neededFor = "initrd"`, `neededFor = "bootloader"` and `safix.initrd.*` settings are refused.

## Remove the installation

Remove the reader and set `safix.enable = false`, keeping the module imported and the same store paths for one switch.
This lets the removal units unmount the stores, retire recorded copies and remove the current links.
Check `findmnt -M /run/safix.d` and `findmnt -M /run/safix.d-for-users` return no mounts before dropping the import on the next switch.
If a store is busy, stop the processes holding it open and repeat the disabled switch.
Removing the module alone is not a cleanup step.
The host identity, ciphertext and restic repository are not deleted.
