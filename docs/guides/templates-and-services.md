---
title: "Templates and services"
---

## What you will have

This page shows how to hand installed values to a systemd service, how to render several values into one file for a program that wants a configuration file, and how to restart the service when a value changes.

Every block below is a region of [`examples/services/`](../../examples/services), a flake this repository evaluates.
It runs grafana on the host `web`, reading a password alice types and a key safix mints.

## Hand a value to a service

`config.safix.secrets.<name>.path` is where an entry is installed, `/run/safix/<name>` by default, readable by root alone.
A unit that runs as another account reads it through systemd credentials, which systemd copies into the unit's own credential directory before it starts:

```nix title="examples/services/hosts/web.nix#service"
  services.grafana.enable = true;
  services.grafana.settings.security = {
    admin_password = "$__file{/run/credentials/grafana.service/admin-password}";
    secret_key = "$__file{/run/credentials/grafana.service/secret-key}";
  };

  systemd.services.grafana.serviceConfig.LoadCredential = [
    "admin-password:${config.safix.secrets."grafana-admin-password".path}"
    "secret-key:${config.safix.secrets."grafana-secret-key".path}"
  ];
```

See [`safix.secrets.<name>.path`](../reference/profile-options.md#safixsecretsnamepath).
The copy systemd makes is outside what safix controls; see [Threat model](../concepts/threat-model.md).

## Render several values into one file

A template's text is public and enters the Nix store, so it holds placeholders and never a value.
safix substitutes the values when it installs, in its private store:

```nix title="examples/services/hosts/web.nix#template"
  safix.templates."grafana.env" = {
    content = ''
      GF_SECURITY_ADMIN_PASSWORD=${config.safix.placeholder."grafana-admin-password"}
      GF_SECURITY_SECRET_KEY=${config.safix.placeholder."grafana-secret-key"}
    '';
    restartUnits = [ "grafana.service" ];
  };
```

The rendered file is installed at `config.safix.templates."grafana.env".path`, here `/run/safix/grafana.env`, with mode `0400`.
A template takes `path`, `mode`, `owner`, `group` and `delivery` as an entry does.
Its text can live in a file of its own, named by `file` in place of `content`, which evaluation reads into the store as it would `content`; setting both, or neither, is refused.
The file holds the placeholders literally, as `<safix:name>`:

```nix title="examples/services/hosts/web.nix#copy"
  safix.templates."grafana-security.ini" = {
    file = ./grafana-security.ini;
    delivery = "copy";
    owner = "grafana";
    group = "grafana";
    restartUnits = [ "grafana.service" ];
  };
```

`delivery = "copy"` makes the rendered output a regular file rather than a link; see [A program that refuses a link](#a-program-that-refuses-a-link).
`name` sets the rendered file's name where it should differ from the attribute name, for example two hosts' `safix.templates.env` rendered as `web.env` and `db.env`.
See [`safix.templates`](../reference/profile-options.md#safixtemplates) and [`safix.placeholder`](../reference/profile-options.md#safixplaceholder).

## Restart the service when a value changes

`restartUnits` and `reloadUnits` sit on a template, as above, or on the entry's own declaration:

```nix title="examples/services/secrets.nix#generator"
  # A value nobody types: 32 random bytes in hexadecimal, minted by safix.
  # It carries no rotation policy, because grafana encrypts data with it and
  # offers no way to re-encrypt under a new key.
  flake.safix.users.alice.private."grafana-secret-key" = {
    generator.type = "hex";
    restartUnits = [ "grafana.service" ];
  };

  flake.safix.users.alice.sharedWith.web."grafana-secret-key" = { };
```

A grant carries no fields of its own, so the units live on the owner's own record of the entry and travel with it to every subject the grant reaches.

## When a unit is notified

Rendering happens inside a private runtime generation, and publication swaps the generation symlink.
Only then are units acted on.

A unit is notified when the value or the rendered text it depends on differs from what the previous generation held.
A value that reads back identically neither restarts nor reloads anything.

A first install notifies nothing.
With no previous generation every entry reads as changed, and a machine still coming up has nothing running to restart.

Restart takes precedence over reload for the same unit: a unit named in both lists is restarted once, not both restarted and reloaded.

At system scope the notification reaches the host's activation machinery.
At user scope on Linux it is a checked `systemctl --user` hook, run after the new generation is live, and a hook failure is reported without undoing publication.
A dry run invokes neither.

## Ownership, paths and modes

`mode` and `path` mean the same thing at both scopes, and nothing in a declaration names a scope.

`owner` and `group` are the system scope's alone.
A user-scope profile refuses an entry that sets either, rather than dropping it, because a dropped ownership field reads afterwards as a claim that was honoured.

A user-mode install mounts no filesystem and changes no ownership, so there is no ownership axis to refuse into.

Two entries resolving onto one path are refused at either scope, because whichever activates second unlinks the first's output.
A template whose name collides with a secret's name is refused for the same reason.

## A program that refuses a link

An installed entry is a symbolic link into the current generation, which most programs follow without noticing.
A program that checks for a regular file, such as one that refuses a key unless `lstat` says it is a file, gets one with `delivery = "copy"`, for example `flake.safix.users.alice.private.tls-key.delivery = "copy";`.
The copy is written beside its path with the entry's mode, owner and group and moved into place by a rename, so the program sees the old file or the new one and never half of either.
Its default path is `/run/safix.d/copy/<name>`, on the store; an explicit `path` must be on ramfs or a tmpfs mounted `noswap`, such as `/run/keys`, and an installation refuses any other with `safix::install_copy_destination_unsafe` before it decrypts anything.
The store records each copy it placed, deletes a copy whose entry is gone after the next generation is published, and never replaces a file it did not place.
A copy never survives a reboot on linux or at system scope on darwin, because every filesystem it may be placed on there is held in memory.
On NixOS and home-manager, switch to a configuration with `safix.enable = false` before removing the import so safix can remove the copies, links and generations it recorded.
Stop consumers first: unlinking a path cannot take a value out of a running program.
See [`safix.secrets.<name>.delivery`](../reference/profile-options.md#safixsecretsnamedelivery).

## Values needed before accounts exist

A password file read while users are being created cannot wait for the ordinary install.
Mark the entry with `neededFor = "users"`, for example `flake.safix.users.alice.private.login-hash.neededFor = "users";`; the field is described in [Declarations](../reference/declarations.md).

Those entries use a separate store and symlink, with `-for-users` appended to the configured roots.

Legacy activation installs them before `users`, which reads every password file again on each switch.
Systemd activation orders them before `systemd-sysusers` or `userborn`.
Under `userborn`, a switch that changes an early entry's ciphertext also restarts `userborn.service`, so userborn reads the new password file at the switch rather than at the next boot.
Ordinary entries stay after user creation.

Systemd activation also orders the normal installer before `sysinit.target`, so a service with default dependencies starts after its secrets are installed without naming the installer.
The normal installer unit stops at shutdown; the early one is not stopped, because stopping it would close an ordering cycle with user creation and the identity's mount.

Provision the decryption identity before that phase.
[`safix.installer.afterActivation`](../reference/profile-options.md#safixinstallerafteractivation) and [`safix.installer.afterUnits`](../reference/profile-options.md#safixinstallerafterunits) order the normal installer and do not postpone the early one past the users it has to precede.

Three things are refused around early entries.
Home-manager cannot request one at all.
An early entry that is not root-owned, or that carries group or other permission bits, is refused.
A template referencing an early secret is refused, because the template renders after the phase that secret exists for.

## Values needed during activation or in the initrd

An activation step that reads a secret, such as one that writes a configuration file from it, needs the value before it runs.
Mark the entry with `neededFor = "activation"` and name `safixInstallActivationSecrets` among the step's dependencies, for example `system.activationScripts.wireguard-config = lib.stringAfter [ "safixInstallActivationSecrets" ] "...";`.
The value is installed into `/run/safix-for-activation/<name>`, in its own root-only store, under either activation mechanism.

A value the initrd needs, such as a key that unlocks a disk or a key for an SSH server in the initrd, is marked `neededFor = "initrd"`.
The systemd initrd installs it into `/run/safix-for-initrd/<name>` before `cryptsetup-pre.target` and `local-fs-pre.target`, and empties and unmounts that store before switching to the root filesystem.
The initrd has its own identity, because the host's are on filesystems it has not mounted: set `safix.initrd.identity.keyFile` to its path inside the initrd, and either have a unit place it there, named in `safix.initrd.afterUnits`, or embed a file from the host with `safix.initrd.identity.embedFrom`.
An embedded identity lies in the initrd image on the boot partition, which on most machines is not encrypted, so evaluation refuses it unless `safix.initrd.acceptUnencryptedIdentity = true;` says you accept that; declare the initrd identity as a machine of its own and grant it only the values the initrd needs.
The boot loader must be one that supports `boot.initrd.secrets`, such as systemd-boot or GRUB.

## Values the boot loader's installation reads

`nixos-rebuild switch` installs the boot loader before it activates the new configuration.
So a file the boot loader's installation reads, a source of `boot.initrd.secrets` or a GRUB password file, cannot come from the activation phase: it is missing on the first switch, which fails, and a rotated value is copied one switch late with nothing said.
Mark such an entry with `neededFor = "bootloader"`:

```nix title="examples/boot-loader/secrets.nix#declare"
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";

    private.initrd-host-key = {
      neededFor = "bootloader";
      acceptUnencryptedBoot = true;
    };

    sharedWith.web.initrd-host-key = { };
  };
```

The boot loader copies the value to the boot partition, which on most machines is not encrypted, so the declaration is refused until `acceptUnencryptedBoot = true;` says you accept that; [Threat model](../concepts/threat-model.md#installed-files-on-a-host) says who can read it there.
Use a value made for this and nothing else: an initrd SSH server's host key should not be the host's own.

The host names the entry's path as it would any other, here for an SSH server in the initrd that asks for a disk's passphrase:

```nix title="examples/boot-loader/web.nix#initrd"
  boot.initrd.network.enable = true;
  boot.initrd.network.ssh = {
    enable = true;
    hostKeys = [ "/etc/ssh/initrd_host_key" ];
    authorizedKeys = config.users.users.root.openssh.authorizedKeys.keys;
  };
  # The path inside the initrd, and the file copied there. hostKeys alone would
  # copy from that same path, and nothing is there on the host.
  boot.initrd.secrets."/etc/ssh/initrd_host_key" =
    lib.mkForce config.safix.secrets.initrd-host-key.path;
```

Give the file a path of its own inside the initrd, outside `/run`.
An initrd's `/run` becomes the booted system's `/run`, so a value copied there stays readable to root until the next reboot, and one copied to a path of safix's stores would block the next installation.
`hostKeys = [ config.safix.secrets.<name>.path ]` alone would do that, because NixOS takes the path on the host as the path in the initrd too; evaluation refuses it.

A GRUB password hash is the same, with `boot.loader.grub.users.<name>.hashedPasswordFile`.

safix installs the entry at `/run/safix-for-bootloader/<name>`, in a memory store of its own, as the first step of installing the boot loader, and removes that store when the boot loader is installed.
`nixos-rebuild switch`, `nixos-rebuild boot`, a rollback and `nixos-install` all do this, for every boot loader NixOS has, and none of them touches the running system's other stores by it.
Nothing can read the value from that path afterwards; an entry a service also reads is declared twice.
The boot partition still holds it while the system runs, and a FAT partition has no owners of its own: mount it with `fileSystems."/boot".options = [ "umask=0077" ];`, or every local user may be able to read the initrd.
If the store cannot be removed, the switch fails and names the directory.

A specialisation must have the same bootloader-phase entries as its parent, with the same values, because the boot loader writes the boot entries of both from the one store; evaluation refuses a difference.
Give a value that differs a name of its own, declare both names in both, and let each configuration's `boot.initrd.secrets` name the one it uses.
If the value cannot be decrypted, the switch fails before the boot loader is touched, and the machine still boots what it did.

The identity must be on the host before the switch.
One that the same configuration places during activation, such as a file of `environment.etc`, is not there the first time: run `nixos-rebuild test` once before `nixos-rebuild switch`.
A host whose first installation is `nixos-install` has been activated in the new root by then, so an identity placed there beforehand or by activation is found; host keys that sshd makes at its first boot are not there yet.

The boot loader writes the initrd secrets of every generation it lists again at each switch, from the paths each names.
So an older generation in the boot menu holds the value of the switch that ran last, not its own, wherever an entry of that name was installed by it.

On safix 0.7.0 and earlier, run `nixos-rebuild test` before every `nixos-rebuild switch` that brings a new or rotated value, which puts the activation-phase value in place before the boot loader reads it.

## A host that hibernates

Hibernation writes every installed value to the resume device in plaintext, whatever filesystem the store is on.
The NixOS module warns when a configuration can do that.
On a server, turn it off:

```nix title="examples/boot-loader/web.nix#hibernation"
  security.protectKernelImage = true;
```

On a laptop, put swap on a volume opened with a passphrase, for example `swapDevices = [ { device = "/dev/mapper/swap"; } ];` over a `boot.initrd.luks.devices.swap` with no `keyFile`.
Where swap is encrypted in a way the configuration does not show, such as a logical volume inside a LUKS one, set [`safix.installer.acceptHibernation`](../reference/profile-options.md#safixinstalleraccepthibernation).

## A disk that is encrypted at the first installation

A disk that must be partitioned and encrypted before the machine first boots, which clan calls the partitioning phase, is not a phase here, because the machine has no identity yet: the operator decrypts the key and hands it to the installer, for example `nixos-anywhere --disk-encryption-keys /tmp/disk.key <(safix get disk-key) ...`.

## What was observed

The NixOS phases are checked on virtual machines booted by the repository's own tests.
`safix-installer-phases-vm` boots a machine from a disk with a boot loader and finds the activation value read by a later activation step, a copy placed on `/run/keys` and removed by a switch to a configuration without it, and an initrd value read by a unit in the systemd initrd from an embedded identity.
After the switch to the root filesystem it finds neither the initrd store nor the initrd identity.
`safix-installer-bootloader-vm` switches a systemd-boot machine and finds an activation-phase source missing from the first switch and stale after a rotation, and a bootloader-phase value in the initrd of the switch that brought it, of a later `boot`, of the switch back, and of a new root entered with `nixos-enter` as `nixos-install` enters it.
With the identity gone it finds the switch failed and the boot partition unchanged.
It then boots an initrd so written, whose own unit reads the value, finds the value nowhere in the booted system's `/run`, `/etc` and other places outside the boot partition, and switches once more.
`safix-installer-bootloader-grub-vm` finds the same first switch and rotation for a GRUB password hash.
`safix-hibernation-vm` hibernates a machine and finds an installed value by reading its swap disk from outside.
`safix-finix-vm` boots a Finix machine and finds a users-phase, an activation-phase and an ordinary entry installed by activation steps.

No physical machine was used for either, and unlocking a real encrypted disk with an initrd value was not observed.
An initrd identity placed by a unit of your own, `nixos-install` itself, an initrd SSH server, and boot loaders other than systemd-boot and GRUB are not covered by these tests.

## Which platform has which feature

| | NixOS | home-manager | nix-darwin | Finix |
| --- | --- | --- | --- | --- |
| `neededFor = "users"` | yes | refused | refused | yes |
| `neededFor = "activation"` | yes | refused | refused | yes |
| `neededFor = "initrd"` | systemd initrd | refused | refused | refused |
| `neededFor = "bootloader"` | yes | refused | refused | refused |
| Warning about hibernation | yes | no | no | no |
| `delivery = "copy"` | yes | yes | yes | yes |
| Template `file` and `name` | yes | yes | yes | yes |
| `identity.sshKeyCommand` | yes | yes | yes | yes |
| `identity.generateKey` | yes | yes | yes | yes |
| `restartUnits`, `reloadUnits` | systemd units | systemd user units | launchd labels; reload refused | refused |

## What can go wrong

- A placeholder naming an entry this profile does not resolve refuses before anything is promoted, as do a path traversal and two outputs colliding on one path.
- A profile bound to declarations that names neither a person nor a host refuses, naming the option that is unset.
- `safix::manifest_key_missing` — a document the manifest names does not hold a key the manifest declares.
- `safix::manifest_owner_unknown` and `safix::manifest_group_unknown` — the account or group named on an entry does not resolve on this host.
- `safix::manifest_mode_unparsable` — a mode is not an octal string.
- `safix::identity_key_file_unreadable` — the configured identity was absent or unreadable, checked before anything is decrypted.
- `safix::install_decrypt_failed` — the identity is readable and is not a recipient of the document.
- An entry with `neededFor = "bootloader"` and no `acceptUnencryptedBoot`, or `acceptUnencryptedBoot` on an entry of another phase, is refused, in nix and in `safix.toml` alike.
- "the boot loader was not touched" — a bootloader-phase value could not be installed; the lines above it say why, and the previous boot entries are as they were.
- "a path of safix's own stores" — `boot.initrd.secrets` copies to `/run/safix…` inside the initrd; give the file a destination such as `/etc/<name>` there.
- An installation still running after [`safix.installer.timeout`](../reference/profile-options.md#safixinstallertimeout) seconds is stopped, and the store keeps its previous generation.

Every code is listed in [Refusals](../reference/refusals.md).
