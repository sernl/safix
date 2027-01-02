---
title: "Profile options"
---

## What this page is for

This page lets you look up every option under `safix.*` — what a NixOS or nix-darwin configuration or a home-manager profile declares to consume secrets — with its type, its default and what it means.

Most options exist at both scopes.
Where one exists at a single scope, the entry says so: **system only** for the NixOS and nix-darwin modules, **home only** for the home-manager module.
Where a default differs between the two, both are given.
What the nix-darwin and Finix modules do differently, and the options each does not declare, are in [nix-darwin](#nix-darwin) and [Finix](#finix) at the end of this page.

The declarations these profiles bind to are in [Declaration options](declarations.md).
safix reads no option outside its own namespace — see the namespace rule in [The model](../concepts/model.md).
Complete configurations for NixOS, NixOS with the dendritic flake-parts pattern, home-manager and nix-darwin are indexed in [examples](../../examples/README.md).

## Binding

#### `safix.enable`

*Type:* boolean. *Default:* `config.safix.secrets != { } || config.safix.templates != { }`.

Whether to install the resolved secrets and public templates.

#### `safix.flake`

*Type:* null or raw. *Default:* `null`.

The consumer flake publishing `safix.lib`; leave it null for imported-only deployments, or supply `safix.lib` directly.

#### `safix.lib`

*Type:* null or raw. *Default:* `config.safix.flake.safix.lib`.

The registry resolver projection this profile resolves through.

#### `safix.user`

*Type:* null or string. *Default:* `null` at system scope, `config.home.username` at home scope.

The registry person selected by this profile, mutually exclusive with `safix.machine`.

#### `safix.machine`

*Type:* null or string. *Default:* `null`.

The registry machine selected instead of a person; a machine needs no hostname.

#### `safix.hostname`

*Type:* null or string. *Default:* `config.networking.hostName` at system scope; at home scope the enclosing system's hostname where one is available, and `null` standalone.

The hostname used for a registry person's host-scoped resolution.

#### `safix.tags`

*Type:* list of strings. *Default:* the selected machine's declared tags, or an empty list.

The tags used by registry per-tag selection.

## Resolved secrets

#### `safix.secrets`

*Type:* attribute set of resolved entries. *Read-only.*

The resolved registry entries merged once with `safix.importedSecrets` and `safix.convertedSecrets`, with deployment defaults applied.
This is what a service reads: pass `config.safix.secrets.<name>.path` to the unit that needs the value.

#### `safix.importedSecrets`

*Type:* attribute set of entries, taking the same submodule as `safix.secrets`.
*Default:* `{ }`.

Explicit encrypted sources, including migration-produced declarations, merged with the registry resolution; a colliding entry is refused, and nothing here declares recipient policy.

#### `safix.convertedSecrets`

*Type:* attribute set of conversions. *Default:* `{ }`.

Certificates and keys installed as part of another resolved secret, in the encoding a program reads.
Each joins `safix.secrets` under its own name, so its path is `config.safix.secrets.<name>.path`; a name a resolved secret already has is refused.
The value is converted in memory after it is decrypted and before the generation is written, and the stored value is unchanged.
A value that does not convert refuses the whole installation with `safix::key_unconvertible`, and the previous generation stays in place.
See [Certificates and keys](../guides/certificates-and-keys.md#install-them-on-a-host).

#### `safix.convertedSecrets.<name>.from`

*Type:* string. *No default.*

The secret whose value is converted, by its name in `safix.secrets`.
One this configuration does not resolve, or one that is converted itself, is refused at evaluation.

#### `safix.convertedSecrets.<name>.type`

*Type:* one of `"x509_certificate"`, `"x509_certificate_chain"`, `"x509_issuer_chain"`, `"pkcs8_private_key"`. *No default.*

What is installed; [Certificates and keys](declaration-file.md#certificates-and-keys) says what each type takes from the source and what it refuses.

#### `safix.convertedSecrets.<name>.format`

*Type:* one of `"pem"`, `"der"`. *Default:* `"pem"`.

The encoding written; `"der"` is for one certificate or key, and a chain asking for it is refused at evaluation.
The ciphertext format is the source's, and is not named here.
A template may reference a converted secret in `pem`, and one in `der` is refused when the manifest is built.

`path`, `mode`, `owner`, `group`, `uid`, `gid`, `restartUnits`, `reloadUnits`, `neededFor`, `acceptUnencryptedBoot` and `delivery` mean what they do for any other entry, below.
None is inherited from the source.

### The fields of one entry

Every field below is a field of `safix.secrets.<name>`, where it is a read-only result of resolution, and of `safix.importedSecrets.<name>`, where you may set it.
See [Templates and services](../guides/templates-and-services.md).

#### `safix.secrets.<name>.name`

*Type:* string. *Default:* the attribute name.

The entry name inside the generation.

#### `safix.secrets.<name>.key`

*Type:* string. *Default:* the entry's own name.

The slash-separated document key; an empty string selects the whole document.

#### `safix.secrets.<name>.path`

*Type:* string.
*Default:* for a link, the entry name below `safix.installer.symlinkPath`; for a copy, the entry name below `<secretsMountPoint>/copy`.
An entry of a phase other than `services` takes the phase's suffix on the root: `-for-users`, `-for-activation`, `-for-initrd` or `-for-bootloader`.

The installed path; an explicit path is preserved.
A link may be placed anywhere outside the stores.
A copy may be placed at its default path, or at an explicit path on a filesystem no weaker than the store: at system scope on linux, ramfs or a tmpfs mounted `noswap`; at home scope on linux, any tmpfs or ramfs; at system scope on darwin, a tmpfs that honours ownership; at home scope on darwin, the filesystem of the store.
The installation refuses any other placement of a copy with `safix::install_copy_destination_unsafe`, before it decrypts anything.

#### `safix.secrets.<name>.sopsFile`

*Type:* absolute path. *No default.*

The encrypted source document; ciphertext, unlike private identities, may be stored in the Nix store.

#### `safix.secrets.<name>.format`

*Type:* one of `"yaml"`, `"json"`, `"dotenv"`, `"ini"`, `"binary"`, `"age"`.
*Default:* `"yaml"`.

The explicit ciphertext format; `age` selects a raw age document.

#### `safix.secrets.<name>.mode`

*Type:* string. *Default:* `"0400"`.

The installed permission bits, as an octal string.

#### `safix.secrets.<name>.owner`

*Type:* null or string. *Default:* `null`.

The owner name, or `null` to use the uid; a user install rejects ownership overrides.

#### `safix.secrets.<name>.group`

*Type:* null or string. *Default:* `null`.

The group name, or `null` to use the gid; a user install rejects ownership overrides.

#### `safix.secrets.<name>.uid`

*Type:* integer. *Default:* `0`.

The numeric owner used when `owner` is null.

#### `safix.secrets.<name>.gid`

*Type:* integer. *Default:* `0`.

The numeric group used when `group` is null.

#### `safix.secrets.<name>.restartUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units restarted when the installed value changes; a user installation uses `systemctl --user`.
On darwin these are launchd labels, restarted with `launchctl kickstart -k` in the system domain, or the user's gui domain at home scope.

#### `safix.secrets.<name>.reloadUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units reloaded when the installed value changes; a user installation uses `systemctl --user`.
Refused at evaluation on darwin, where launchd has no reload verb.

#### `safix.secrets.<name>.neededFor`

*Type:* one of `"services"`, `"users"`, `"activation"`, `"initrd"`, `"bootloader"`. *Default:* `"services"`.

The phase the value is installed in.
`services` installs after users exist and before services start.
`users` installs before user creation, for a password file.
`activation` installs during activation, before the steps that name `safixInstallActivationSecrets` among their dependencies, for an activation step that reads a secret.
`initrd` installs in the systemd initrd, before `cryptsetup-pre.target` and `local-fs-pre.target`, and the store is removed before the switch to the real root; see [`safix.initrd`](#safixinitrdidentitykeyfile).
`bootloader` installs immediately before the program that installs the boot loader, for a source of `boot.initrd.secrets` or a GRUB password file, and the store is removed when that program has ended.
It needs [`acceptUnencryptedBoot`](#safixsecretsnameacceptunencryptedboot), a failure to install stops the boot loader from being touched, and evaluation refuses a path outside its store.
If the store cannot be removed, the switch fails and names it.
Evaluation also refuses `restartUnits` and `reloadUnits` on such an entry, which could never act; a container, which has no boot loader; a `boot.initrd.secrets` destination under `/run` for its value, because an initrd's `/run` becomes the booted system's; and a specialisation whose bootloader-phase entries are not its parent's.
A `boot.initrd.secrets` destination under the link of any phase's store is refused for every source, because the next installation would refuse to replace what the initrd left there.
Evaluation warns where `boot.initrd.secrets` or a GRUB user's password file names an entry of another phase, because every other phase is installed after the boot loader.
Evaluation warns where an initrd entry names `restartUnits` or `reloadUnits`, which never act there.
An initrd entry's `sopsFile` must be in the Nix store, because the initrd holds nothing else from it; evaluation refuses one that is not.
Each phase other than `services` has its own root-only store and link, named with the phase's suffix, and requires root ownership and an owner-only mode.
A home scope accepts only `services`; nix-darwin refuses every other phase; Finix refuses `initrd` and `bootloader`.
A template may reference only `services` entries.
This option replaces `neededForUsers`: `neededForUsers = true` is now `neededFor = "users"`.
A configuration that still sets `neededForUsers`, to either value, fails evaluation with a message naming `neededFor = "users"`, as does a declaration in nix and `needed_for_users` in `safix.toml`.

#### `safix.secrets.<name>.acceptUnencryptedBoot`

*Type:* boolean. *Default:* `false`.

The explicit acceptance that the value lies on the boot partition, which on most machines is not encrypted: whoever can read that partition, or the disk while the machine is off, reads the value.
Every local user can as well where the partition is mounted readable to them, as a FAT one is unless a `umask` says otherwise.
An entry with `neededFor = "bootloader"` is refused without it, and an entry of any other phase is refused with it.
An entry from the declarations carries the declaration's own; set it here only for `safix.importedSecrets`, and on `safix.convertedSecrets` for a converted value, which does not take its source's.

#### `safix.secrets.<name>.delivery`

*Type:* one of `"link"`, `"copy"`. *Default:* `"link"`.

How the value reaches its path.
A link is a symbolic link into the current generation, replaced by a rename when the generation changes.
A copy is a regular file holding the value, for a program that refuses a symbolic link; it is written beside its destination with the entry's mode, owner and group, synced, and moved into place by a rename, so a reader sees the old file or the new one.
The store records every copy it placed, in `<secretsMountPoint>/copies.json`, which holds paths and no value.
A copy never replaces a file the record does not list, and an installation that finds one refuses before it decrypts anything.
When an entry stops being a copy, or is removed, its copy is deleted after the new generation is published; a path some entry now links is left to the link.
A copy that cannot be deleted stays in the record, the installation reports it after publishing, and the next installation deletes it.
On linux and at system scope on darwin every filesystem a copy is accepted on is held in memory, so a copy never survives a reboot, wherever its path is: no persistent filesystem meets the rule, and a disk filesystem such as ext4, btrfs, xfs or zfs is refused.
At home scope on macOS the default store is on disk in the user's temporary directory; set [`safix.installer.darwinUserStore`](#safixinstallerdarwinuserstore) to require the private tmpfs.
On NixOS and home-manager, switch with `safix.enable = false` before removing the import.
Safix removes the links, copies and generations it recorded, not a file someone replaced or the original identity.
Stop consumers before the switch: an open file can stay readable after removal.
On Linux this uses home-manager's systemd unit switching.
If you disabled that, run `safix install --retire --user` as the account owner after switching.
The nix-darwin module's removal deletes every copy the record lists before it empties the store.

## Templates

#### `safix.templates`

*Type:* attribute set of templates. *Default:* `{ }`.

Public templates rendered with secrets only in private runtime state.

#### `safix.templates.<name>.name`

*Type:* string. *Default:* the attribute name.

The rendered template's name: the file name in the generation and the name refusals use.
Two templates with one name are refused at evaluation.

#### `safix.templates.<name>.content`

*Type:* lines. *Default:* the contents of `file` where it is set, otherwise empty.

The public template text containing `safix.placeholder` tokens; this text enters the Nix store, so never put plaintext secrets in it — substitution happens only at runtime.

#### `safix.templates.<name>.file`

*Type:* null or path. *Default:* `null`.

A file holding the template text, read at evaluation in place of `content`; setting both, or neither, is refused at evaluation.
Like `content`, the file's text enters the Nix store and must carry placeholders, never values.

#### `safix.templates.<name>.delivery`

*Type:* one of `"link"`, `"copy"`. *Default:* `"link"`.

How the rendered template reaches its path, as for an entry's [`delivery`](#safixsecretsnamedelivery).

#### `safix.templates.<name>.path`

*Type:* string. *Default:* `name` below `safix.installer.symlinkPath`, or below `<secretsMountPoint>/copy` for a copy.

The installed rendered-template path.

#### `safix.templates.<name>.mode`

*Type:* string. *Default:* `"0400"`.

The installed permission bits, as an octal string.

#### `safix.templates.<name>.owner`

*Type:* null or string. *Default:* `null`.

The owner name, or `null` to use the uid; a user install rejects ownership overrides.

#### `safix.templates.<name>.group`

*Type:* null or string. *Default:* `null`.

The group name, or `null` to use the gid; a user install rejects ownership overrides.

#### `safix.templates.<name>.uid`

*Type:* integer. *Default:* `0`.

The numeric owner used when `owner` is null.

#### `safix.templates.<name>.gid`

*Type:* integer. *Default:* `0`.

The numeric group used when `group` is null.

#### `safix.templates.<name>.restartUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units restarted when the rendered template changes; a user installation uses `systemctl --user`.
On darwin these are launchd labels, as for an entry's `restartUnits`.

#### `safix.templates.<name>.reloadUnits`

*Type:* list of strings. *Default:* `[ ]`.

The units reloaded when the rendered template changes; a user installation uses `systemctl --user`.
Refused at evaluation on darwin.

#### `safix.placeholder`

*Type:* attribute set of strings. *Read-only;* a runtime placeholder for every resolved secret name.

The literal runtime placeholder tokens; nix never substitutes secret plaintext.

## Identity

#### `safix.identity.keyFile`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`.

The absolute private age identity path.

#### `safix.identity.sshKeyPaths`

*Type:* list of strings. *Default:* `[ ]`.

The absolute private SSH identity paths, outside the Nix store; an unreadable individual SSH key is skipped.

#### `safix.identity.sshKeyCommand`

*Type:* null, or a nonempty list of strings whose first is an absolute path. *Default:* `null`.

A command that prints the SSH private key to decrypt with, run as an argument vector with no shell.
Its standard output is read into memory and handed to `ssh-to-age` on its standard input, so the key is never written to a file and never appears in an argument vector; the age identity it converts to is written where every converted identity goes, the identity file on the store.
Its standard error reaches the installation's log, and its standard input is empty.
A command that cannot run, exits non-zero, prints nothing, or prints a key that does not convert refuses the installation with `safix::install_ssh_key_command_failed`.
The command runs within `safix.installer.timeout`.
It is an explicit identity, so at system scope it turns host-key derivation off.
Only an ed25519 key converts; an RSA key from a command is refused, where an RSA key file in `sshKeyPaths` is used natively.

#### `safix.identity.gnupgHome`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`.

The private GnuPG home directory; where set, it must be a readable directory at activation.

#### `safix.identity.deriveHostKeys`

*Type:* boolean. *Default:* `true`. **System only.**

Derive SSH identities from the OpenSSH host keys of the types [`safix.identity.deriveHostKeyTypes`](#safixidentityderivehostkeytypes) names, ed25519 alone by default, where no explicit identity is configured and `services.openssh.enable` or `services.openssh.generateHostKeys` is on; keys in either safix store are excluded.
See [Unattended hosts](../guides/unattended-hosts.md).

#### `safix.identity.deriveHostKeyTypes`

*Type:* list of `"ed25519"` and `"rsa"`. *Default:* `[ "ed25519" ]`. **System only.**

The host key types a derived identity is taken from, in the order they are tried.
An ed25519 key is converted to an age identity with `ssh-to-age`; an RSA key is not converted, because age and sops decrypt with it directly, and it opens only what is wrapped to its `ssh-rsa` line.
Add `"rsa"` only where a host's files are wrapped to its RSA host key, as on a host migrated from agenix that has no ed25519 key; the RSA key must be 2048 bits or more, the smallest age and sops encrypt to, and a smaller `ssh-rsa` recipient is refused with `safix::rsa_recipient_too_small`.
See [Coming from agenix](../guides/migrating-from-sops-nix-and-agenix.md#rsa-host-keys).

#### `safix.identity.derivedHostKeys`

*Type:* list of strings. *Read-only and internal.* **System only.**

The derived host identity paths, shared by the manifest, the preflight and the mount ordering.

#### `safix.identity.generateKey`

*Type:* boolean. *Default:* `false`.

Generate the configured age `keyFile` at activation where it is absent, and publish its public recipient beside it as `<keyFile>.pub`, mode 0444; an existing private identity is never overwritten, and the recipient file is rewritten from it at every activation.
The activation prints the recipient when it mints one.
At system scope the step runs whether or not `safix.enable` is set, so a host with nothing to install yet mints the identity it will be enrolled with, and it runs before every installation step; see [Unattended hosts](../guides/unattended-hosts.md#bringing-up-a-new-host).
Requires `keyFile`.
The identity is the kind [`safix.identity.generateKeyKind`](#safixidentitygeneratekeykind) names, hybrid by default, asked of the `age-keygen` that `SAFIX_AGE_KEYGEN` names (by default the one this module was built with) as `-pq=true` or `-pq=false` wherever its help names `-pq`, because the unflagged default differs between age versions.
Its recipient is read back before the file is installed, and an `age-keygen` that mints any other kind fails the step, naming itself and the kind it minted, and leaves no key file.

#### `safix.identity.generateKeyKind`

*Type:* `"hybrid"` or `"classic"`. *Default:* `"hybrid"`.

The kind of identity [`safix.identity.generateKey`](#safixidentitygeneratekey) mints, at user and at system scope: `hybrid`, X25519 combined with ML-KEM-768, whose recipient begins `age1pq1`, or `classic`, X25519 alone, whose recipient begins `age1`.
It applies only when a key file is minted; an existing one is kept whatever its kind.

A host that mints its own key is declared with the recipient that key has, so this option decides the kind of `flake.safix.machines.<name>.recipient`.
A host declared by its SSH host key has a classic recipient whatever this says, because `ssh-to-age` derives an X25519 one.

A SOPS file may name both kinds.
A raw age file (`format = "age"`) cannot, and safix refuses to write one whose audience mixes them, with `safix::raw_age_recipients_mixed`; see [Refusal codes](refusals.md).
So every subject of a raw age file needs one kind: set `classic` on a host or a profile that shares such a file with a machine declared by its SSH host key, with an SSH recipient, or with a holder of a hardware recovery key.

#### `safix.identity.order`

*Type:* null or list of `"file"`, `"plugin"`, `"ssh"`, `"pgp"`. *Default:* `null`. **Home only.**

Exported to the login session as `SAFIX_IDENTITY_ORDER`: the kinds of identity the `safix` command offers when it decrypts, in this order; see [Environment](environment.md#safix_identity_order).
An empty list fails evaluation.

#### `safix.identity.exportToSession`

*Type:* boolean. *Default:* `false`. **Home only.**

Export `keyFile` as `SAFIX_AGE_KEY_FILE`, `sshKeyPaths` as `SAFIX_AGE_SSH_KEY_PATHS` (an empty list offers no SSH key) and `gnupgHome` as `SAFIX_GNUPGHOME` to the login session, so the `safix` command offers the identities this profile declares.

#### `safix.identityPreflight`

*Type:* boolean. *Default:* `true`. **Home only.**

Check identity presence and readability before `checkLinkTargets`; this does not check decryption and cannot undo an enclosing NixOS switch.

## secretspec provider

#### `safix.secretspecProvider.enable`

*Type:* boolean. *Default:* `false`. **NixOS and home-manager only.**

Register safix as secretspec's provider for `safix://` addresses.
On NixOS it puts the installer package on `environment.systemPackages` and installs the claim `safix provider register` writes as `/etc/secretspec/providers.d/safix.secretspec.json`, a copy of mode `0444` naming `/run/current-system/sw/bin/safix`.
In home-manager it puts the package on `home.packages` and writes the claim, as a regular file, into secretspec's user `providers.d` directory at activation.
It is independent of `safix.enable`.
The endpoint still serves only repositories whose root is on the user's provider-roots list, which `safix provider allow` edits; see [the secretspec guide](../guides/secretspec.md).

## Scheduled rotation

The home-manager, NixOS and nix-darwin modules can schedule rotation under a person's identity.
These options are independent of `safix.enable`.
See [Rotating secrets](../guides/rotating-secrets.md).

#### `safix.rotation.enable`

*Type:* boolean. *Default:* `false`.

Install a systemd user timer on Linux or a launchd agent on macOS running `safix rotate --due --yes` against `safix.rotation.repository`.
The identity it runs under must decrypt without a prompt and without a card, since a unit has no terminal and no pinentry.
The timer commits locally and pushes nothing; machines receive the rotated values on their next rebuild.
With [service rotation](../guides/rotating-secrets.md#change-a-password-at-the-service) the timer can change a password at the service before deployment.
Clients with only one password cannot reconnect until deployed.
The timer can finish a manual retirement decision but cannot authorize retirement.

#### `safix.rotation.account`

*Type:* string. **NixOS and nix-darwin only.**

Name the local account that owns the checkout and its identity, for example `"alice"`.
The system modules require this option when rotation is enabled and refuse `root`.
On macOS the agent exits for every other account before entering the checkout.
In home-manager the job runs as the profile owner instead.

#### `safix.rotation.repository`

*Type:* null or string. *Default:* `null`.

The absolute path of the working checkout where the scheduled command runs.
A string rather than a path, so the repository is not copied into the nix store at evaluation.
Enabling the timer without one is an assertion failure.

#### `safix.rotation.onCalendar`

*Type:* string. *Default:* `"daily"`.

Linux takes a systemd `OnCalendar` expression and uses a persistent timer.
On macOS use `hourly`, `daily`, `weekly` (Monday), `monthly`, `yearly`, `HH:MM` or a weekday and time such as `Mon *-*-* 03:00:00`.
The day, month and year schedules start at midnight; launchd has no seconds field, so seconds must be zero.
Evaluation refuses a schedule the agent cannot express.

#### `safix.rotation.allowDiskStaging`

*Type:* boolean. *Default:* `false`.

Permit temporary plaintext on disk if rotation needs staging and no suitable memory filesystem is available.
On macOS prefer the [private tmpfs for this account](../guides/macs-without-nix.md#install-for-one-account).
This option does not change the store where installed secrets live.

#### `safix.rotation.notify`

*Type:* list of strings. *Default:* `[ ]`.

For example, `notify = [ "/home/alice/bin/report-rotation" "daily" ];` runs the named program on failure or when work remains for a person.
The first string must be an absolute path.
All arguments are public and the program receives a [JSON report](cli/generating-and-rotating.md#rotate) on standard input.
Leave the list empty to disable notifications.

#### `safix.rotation.environment`

*Type:* attribute set of strings. *Default:* `{ }`.

The environment the rotation unit runs with: the identity the values are decrypted and re-encrypted under, and anything a generator's own script needs.
It names no secret value, because a value set here would be world-readable in the nix store.

## Installer

#### `safix.installer.package`

*Type:* package. *Default:* `pkgs.safix`.

The safix package used at activation.

#### `safix.installer.validationPackage`

*Type:* package. *Default:* the installer package, or the build-platform safix package for cross builds.

The build-platform package used to validate manifests.

#### `safix.installer.validate`

*Type:* boolean. *Default:* `true`.

Validate ciphertext documents and include their input hash; where false, validate only manifest metadata.
Where the repository requires signatures, evaluation refuses `false`.
A pending machine still checks public outputs, but only names its encrypted documents until you enrol it.
Its installer refuses to install anything while it is pending.
An imported secret must use a document covered by a signed placement in that repository.

#### `safix.installer.keepGenerations`

*Type:* integer. *Default:* `1`.

The number of generations retained; zero retains all.

#### `safix.installer.timeout`

*Type:* null or positive integer. *Default:* `300`.

The seconds one installation may run before it is stopped, with SIGTERM and then SIGKILL ten seconds later; `null` runs it without a bound.
Every path that installs runs under it: the NixOS units and activation scripts, the home-manager unit and activation, and the nix-darwin activation and launchd job.

Decryption takes about a second, so the default leaves room for a slow age plugin or key agent.
What it bounds is a prompt nobody can answer: at boot the NixOS installer runs before `sysinit.target`, so without a bound such a prompt holds boot forever.

A stopped installation exits non-zero and prints a line naming this option.
A unit that requires the installer, such as `userborn.service` or `systemd-sysusers.service` for early entries, then does not start, and the switch reports the failure; units merely ordered after it start as they would after any failed installation.
The store keeps its previous generation, or the new one whole if it was published before the stop: a generation becomes visible only by the rename of the store's symlink.
A stop after that rename can leave the changed values' `restartUnits` and `reloadUnits` unsignalled until they next change.

#### `safix.installer.log`

*Type:* list of `"keyImport"` or `"secretChanges"`. *Default:* `[ ]`.

The optional installer logging classes; neither logs secret values.

#### `safix.installer.secretsMountPoint`

*Type:* string. *Default:* `"/run/safix.d"` at system scope, `"%r/safix.d"` at home scope.

The generation root; at home scope the installer expands `%r` to the session runtime directory.

#### `safix.installer.symlinkPath`

*Type:* string. *Default:* `"/run/safix"` at system scope, `"%r/safix"` at home scope.

The current-generation symlink, and the default parent of installed paths.

#### `safix.installer.environment`

*Type:* attribute set of strings. *Default:* `{ }`.

The installer environment; safix supplies `HOME`, tool paths and a PATH including age plugins, and a variable set here wins — see [Environment](environment.md).

#### `safix.installer.agePlugins`

*Type:* list of packages. *Default:* `[ ]`.

The age plugin packages available to the installer and to crypto subprocesses.

#### `safix.installer.useTmpfs`

*Type:* boolean. *Default:* `false`. **System only.**

Use tmpfs instead of ramfs for both secret stores.
The installer mounts tmpfs with `noswap`; a kernel that refuses `noswap` gets ramfs instead, never a swappable tmpfs.

An existing store is reused only when the mount point is itself a mount, read from `/proc/self/mountinfo`: a ramfs, or, with this option on, a tmpfs with `noswap` among its options.
Anything else gets a store mounted over it.

Turning this on for a running host keeps the existing ramfs until reboot.
Turning it off mounts ramfs over the existing tmpfs, whose earlier generations stay in memory, unreachable, until reboot.
A running tmpfs store without `noswap` gets a `noswap` store mounted over it in the same way.

Neither filesystem keeps a value out of a hibernation image; see the next option.

#### `safix.installer.acceptHibernation`

*Type:* boolean. *Default:* `false`. **NixOS only.**

The declaration that installed values may be written to this host's hibernation image, which silences the warning that they would be.
Hibernation writes memory to the resume device, the secret stores included; [Threat model](../concepts/threat-model.md#hibernation-and-copies-of-memory) names the remedies.

The warning appears where safix installs an entry of the `services`, `users` or `activation` phase, or a template, and the configuration can hibernate to a device it does not show to be encrypted:

- `boot.resumeDevice`, or `resume=` in `boot.kernelParams`, names a device; or
- the host boots with EFI and `swapDevices` names a device or a file, because systemd then hibernates to it and resumes from it with no further configuration.

It does not appear where one of these holds:

- `boot.kernelParams` has `nohibernate`, which `security.protectKernelImage` and ZFS add, `hibernate=no`, `lockdown=integrity` or `lockdown=confidentiality`;
- `systemd.sleep.settings.Sleep` disallows hibernation, or the targets `hibernate`, `hybrid-sleep` and `suspend-then-hibernate` are all disabled;
- the device, or the filesystem a swap file is on, is `/dev/mapper/<name>` of a `boot.initrd.luks.devices.<name>` with no `keyFile`, or the swap has `randomEncryption`;
- the configuration is a container's.

Two things the configuration does not show make it wrong: swap encrypted some other way, such as a logical volume inside a LUKS one or a filesystem named by its UUID, warns although it is safe; and a swap partition systemd finds by its partition type, declared nowhere, does not warn although it is not.
Set this option for the first.

#### `safix.updates.enable`

*Type:* boolean. *Default:* false. **NixOS, System Manager and nix-darwin.**

Accept signed service values without a system rebuild.
First enrol the machine, sign the project, review its plan with `safix sign --machine web` and commit that approval.
Keep installer validation enabled and activate a configuration built from the reviewed project.
Unsigned projects and Home Manager installations still use ordinary rebuilds.

```nix
safix.updates = {
  enable = true;
  url = "https://updates.example.org/releases";
  every = "1h";
  maxAge = "6h";
  credentialFile = "/etc/safix/web.token";
};
```

Only `enable` is required.
Build the machine directory with `safix bundle web --output release/web` after approving any changes.
Copy it over SSH and run `sudo safix host update --from /root/release/web`, or publish it at `https://updates.example.org/releases/web/`.
Setting `url` adds a timer; `every` defaults to `1h` and `maxAge` is optional.
`credentialFile` is a root-only bearer token file outside the store, not the token itself.
`notify` takes a list of public command arguments, beginning with an absolute executable path.
See [fetch options](cli/hosts.md#options) for limits and [server access](../guides/servers-without-nix.md#let-a-server-fetch-signed-updates) for publication precautions.

Updates can replace ciphertext, not the running configuration's entries, owners, paths, templates or service actions.
If policy changes, pull the latest project, review the plan and rebuild first.
`sudo safix host status --json` reports `updates.pendingRebuild` for changed user, activation, bootloader and initrd inputs.
A document used before the service installer runs cannot confirm automatic retirement, even if it also supplies a service.
Use a separate document for a value that must rotate independently.

On activation and boot, the installer uses the running system's policy and the newest verified version of each compatible document on its signed line.
An older configuration can grant different access to a newer value; inspect `olderConfiguration` and `changedAccess` before relying on a rollback.
If an older configuration omits an entry, safix keeps its latest accepted ciphertext and proof until an approved successor plan drops it.
Switching back restores that version even without network access.
`staleConfiguration` means the configuration was built without the latest values: pull and rebuild.
A fork or a missing successor withholds that entry and its templates, removes their previous outputs, and fails the installer after installing the rest.
Check `refusedEntries`, resolve the signed history and rebuild.
Make readers wait for the required files, especially on launchd where jobs can start in parallel.

Persist all of `/var/lib/safix` on Linux or `/var/db/safix` on macOS and mount it before installation.
A memory-backed directory is refused.
Boot can reinstall the recorded selection from read-only or full state storage.
If you boot another system generation while storage is full or read-only, safix installs the verified selection for that configuration and warns that it could not record it.
The previous trust record remains in force.
Until you restore writable storage and reactivate, the installation cannot receive updates or confirm retirement.
First activation and incoming updates always require writable storage.
If the private selection or its index is damaged, restore the complete directory from a current trusted backup and reactivate the system.
If no backup exists, stop updates and consumers, move the damaged directory aside, verify the latest project and approvals independently and rebuild from that trusted revision.
Starting with empty state loses replay protection against versions accepted before the reset.
Avoid rolling back this directory with disk snapshots, and remove boot choices that predate or disable the option before retiring a credential.

#### `safix.installer.useSystemdActivation`

*Type:* boolean. *Default:* true where the host enables `systemd.sysusers` or `services.userborn`. **System only.**

Install with units instead of legacy activation scripts.
The normal installer is ordered before `sysinit.target`, so a service with default dependencies starts after its secrets are installed, and it stops at shutdown.
Identity paths must therefore be on filesystems mounted before `sysinit.target`; an identity on a later mount, such as a network filesystem, forms an ordering cycle.

#### `safix.installer.afterActivation`

*Type:* list of strings. *Default:* `[ ]`. **System only.**

Additional legacy activation steps the normal installer waits for; early identities must be available before user creation.
The activation-phase installer, the step `safixInstallActivationSecrets`, waits for them too; it runs under either activation mechanism, because activation scripts run under both.

#### `safix.installer.afterUnits`

*Type:* list of strings. *Default:* `[ ]`. **System only.**

Additional units the normal installer waits for; these are not added to the pre-user unit, which would create a user-creation ordering cycle.

The installer runs before `sysinit.target`, so each named unit must itself run before `sysinit.target`, which for a service means default dependencies off.
Evaluation refuses a named service defined through `systemd.services` with default dependencies on; units defined elsewhere are not checked.

#### `safix.initrd.identity.keyFile`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`. **NixOS only.**

The age identity the initrd phase decrypts with, as a path inside the initrd.
Required when an entry sets `neededFor = "initrd"` unless `sealedFrom` supplies a TPM credential.
Name a path outside `/run`: an initrd's `/run` becomes the booted system's, and evaluation warns where an embedded identity would stay there.
The initrd installer reads only this identity: the host's other identities are on filesystems the initrd has not mounted.

#### `safix.initrd.identity.embedFrom`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`. **NixOS only.**

A path on the running host whose file the boot loader appends to the initrd at `keyFile`, through `boot.initrd.secrets`.
The initrd file is written by the boot loader installation, outside the Nix store, and is readable by anyone who can read the boot partition; with an unencrypted boot partition the identity is at rest in plaintext.
Requires `safix.initrd.acceptUnencryptedIdentity`.
`keyFile` may also be provided by other means, such as a `boot.initrd.systemd` unit that reads it from a TPM, in which case `embedFrom` stays `null`.

#### `safix.initrd.identity.sealedFrom`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`. **NixOS only.**

Name the credential created on this machine by [`safix host seal-initrd`](cli/hosts.md#host).
Leave `keyFile`, `embedFrom` and `acceptUnencryptedIdentity` unset.
Before writing the boot loader and during activation, safix checks that the TPM opens the credential and the identity can read every early document.
The systemd initrd installs the entries before `cryptsetup-pre.target`.
For a LUKS device named `root` and an entry named `unlock`, set `boot.initrd.luks.devices.root.keyFile = "/run/safix-for-initrd/unlock";`.
Add that value to a LUKS key slot first and keep an independent recovery passphrase.
The TPM protects a disk copy, not the whole machine; see [the threat model](../concepts/threat-model.md).

#### `safix.initrd.acceptUnencryptedIdentity`

*Type:* boolean. *Default:* `false`. **NixOS only.**

The explicit acceptance that the initrd identity is held in the initrd image, unencrypted.
Evaluation refuses `embedFrom` without it, and refuses an initrd identity placed in the Nix store, or in `boot.initrd.systemd.contents`, which puts files in the store, in every case.

#### `safix.initrd.afterUnits`

*Type:* list of strings. *Default:* `[ ]`. **NixOS only.**

Initrd units the initrd installer waits for, such as one that places `keyFile`.

#### `safix.installer.darwinUserStore`

*Type:* boolean. *Default:* `false`. **Home only, macOS.**

Use the private tmpfs created by `sudo safix host setup --user-store NAME` and reinstall at login.
This requires the default store paths.
Installation refuses a missing mount, another owner's mount or a directory accessible to other accounts.

#### `safix.installer.manifest`

*Type:* package. *Read-only;* the user-mode installer manifest. **Home only.**

The public manifest used by activation and the user unit; secret plaintext is never rendered in nix.

## nix-darwin

`darwinModules.safix` is the system scope on nix-darwin.
It declares the binding, entry, template, identity and installer options above, except `safix.installer.useTmpfs`, `safix.installer.useSystemdActivation`, `safix.installer.afterActivation`, `safix.installer.afterUnits` and `safix.secretspecProvider.enable`, which it does not declare.
A walkthrough is in [nix-darwin](../guides/nix-darwin.md).

### The store

The store at `safix.installer.secretsMountPoint` is a tmpfs, mounted by `/sbin/mount_tmpfs` with `nodev,nosuid,noexec` and a 128 MB ceiling.
An existing mount is reused only when `statfs` reports a tmpfs mounted at exactly that path that honours ownership; anything else gets a tmpfs mounted over it, and nothing is written until the same test passes.

The store does not survive a restart, and safix never writes it to a disk filesystem.
It is not unswappable: macOS has no `noswap` and no memory filesystem that cannot be paged, so under memory pressure its pages can be written to the swap files in `/private/var/vm`, which macOS always encrypts.
safix cannot prevent this.
The never-swappable guarantee of `safix.installer.useTmpfs` is linux's.

### When it installs

During activation the installer runs after nix-darwin creates users and generates host keys, and before it places `/etc` and loads launchd jobs.
A refusal there fails the activation at its end, after the other steps have run.

At boot nix-darwin runs no activation, so the launchd daemon `org.nixos.safix-install-secrets` installs again; its output is in `/var/log/safix-install-secrets.log`.
launchd has no ordering between jobs, so a daemon that needs a secret when it starts must wait for the secret's path.

### Identity

`safix.identity.deriveHostKeys` derives the entries of `services.openssh.hostKeys` of the types `safix.identity.deriveHostKeyTypes` names, `/etc/ssh/ssh_host_ed25519_key` by default; add `"rsa"` to that list to derive an RSA host key as well.
nix-darwin generates declared host keys whether or not the SSH daemon is enabled, so no daemon switch is consulted.

### Hooks and owners

`restartUnits` names launchd labels, such as `org.nixos.<name>` for a `launchd.daemons.<name>`.
`reloadUnits`, and `neededFor` naming any phase but `services`, are refused at evaluation.
A copy is supported, and its explicit path must be on a tmpfs that honours ownership.
`safix.initrd` is not declared.
Owner and group names are resolved in the local directory node with `dscl .`, never a network directory.

## Finix

`finixModules.safix` is the system scope on [Finix](https://github.com/finix-community/finix), a NixOS-shaped system whose init is finit rather than systemd.
It declares the binding, entry, template and identity options above and `safix.installer.useTmpfs` and `safix.installer.afterActivation`; it does not declare `safix.installer.useSystemdActivation`, `safix.installer.afterUnits`, `safix.initrd` or `safix.secretspecProvider.enable`.
It installs only through activation steps: `safixInstallUsersSecrets` before Finix's `users` step, `safixInstallActivationSecrets` after `specialfs`, and `safixInstallSecrets` after `users`.
`restartUnits` and `reloadUnits` are refused at evaluation, because finit's service manager is not one the installer drives, and so is `neededFor = "initrd"`, because Finix has no systemd initrd.
Finix declares no SSH host keys as options, so no host key is derived; the identity is `keyFile`, `sshKeyPaths`, `sshKeyCommand` or `gnupgHome`.
