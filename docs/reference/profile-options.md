---
title: "Profile options"
---

## What this page is for

This page lets you look up every option under `safix.*` — what a NixOS or nix-darwin configuration or a home-manager profile declares to consume secrets — with its type, its default and what it means.

Most options exist at both scopes.
Where one exists at a single scope, the entry says so: **system only** for the NixOS and nix-darwin modules, **home only** for the home-manager module.
Where a default differs between the two, both are given.
What the nix-darwin module does differently, and the options it does not declare, are in [nix-darwin](#nix-darwin) at the end of this page.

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

The resolved registry entries merged once with `safix.importedSecrets`, with deployment defaults applied.
This is what a service reads: pass `config.safix.secrets.<name>.path` to the unit that needs the value.

#### `safix.importedSecrets`

*Type:* attribute set of entries, taking the same submodule as `safix.secrets`.
*Default:* `{ }`.

Explicit encrypted sources, including migration-produced declarations, merged with the registry resolution; a colliding entry is refused, and nothing here declares recipient policy.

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

*Type:* string. *Default:* the entry name below `safix.installer.symlinkPath`, or below `symlinkPath-for-users` for early entries.

The installed path; an explicit path is preserved.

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

#### `safix.secrets.<name>.neededForUsers`

*Type:* boolean. *Default:* `false`.

Install before user creation, in an independent root-only store; unsupported at home scope, and refused on nix-darwin, which sets no user password from a file.

## Templates

#### `safix.templates`

*Type:* attribute set of templates. *Default:* `{ }`.

Public templates rendered with secrets only in private runtime state.

#### `safix.templates.<name>.content`

*Type:* lines. *No default.*

The public template text containing `safix.placeholder` tokens; this text enters the Nix store, so never put plaintext secrets in it — substitution happens only at runtime.

#### `safix.templates.<name>.path`

*Type:* string. *Default:* the template name below `safix.installer.symlinkPath`.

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

#### `safix.identity.gnupgHome`

*Type:* null, or an absolute path outside the Nix store. *Default:* `null`.

The private GnuPG home directory; where set, it must be a readable directory at activation.

#### `safix.identity.deriveHostKeys`

*Type:* boolean. *Default:* `true`. **System only.**

Derive SSH identities from OpenSSH ed25519 host keys where no explicit identity is configured and `services.openssh.enable` or `services.openssh.generateHostKeys` is on; keys in either safix store are excluded.
See [Unattended hosts](../guides/unattended-hosts.md).

#### `safix.identity.derivedHostKeys`

*Type:* list of strings. *Read-only and internal.* **System only.**

The derived host identity paths, shared by the manifest, the preflight and the mount ordering.

#### `safix.identity.generateKey`

*Type:* boolean. *Default:* `false`. **Home only.**

Generate the configured age `keyFile` at activation where it is absent; its public recipient must still be enrolled separately, and an existing private identity is never overwritten.
The identity is the kind [`safix.identity.generateKeyKind`](#safixidentitygeneratekeykind) names, hybrid by default, asked of the `age-keygen` that `SAFIX_AGE_KEYGEN` names (by default the one this module was built with) as `-pq=true` or `-pq=false` wherever its help names `-pq`, because the unflagged default differs between age versions.
Its recipient is read back before the file is installed, and an `age-keygen` that mints any other kind fails the step, naming itself and the kind it minted, and leaves no key file.

#### `safix.identity.generateKeyKind`

*Type:* `"hybrid"` or `"classic"`. *Default:* `"hybrid"`. **Home only.**

The kind of identity `safix.identity.generateKey` mints: `hybrid`, X25519 combined with ML-KEM-768, whose recipient begins `age1pq1`, or `classic`, X25519 alone.
A raw age file cannot be encrypted to both kinds, so a person who shares one with a machine or holds a hardware recovery key needs `classic`; see `safix::raw_age_recipients_mixed` in [Refusal codes](refusals.md).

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

These four are the workstation timer that re-mints aged values.
They are **home only**, they take effect on Linux alone, and they are independent of `safix.enable`: a machine that consumes secrets need not rotate any.
See [Rotating secrets](../guides/rotating-secrets.md).

#### `safix.rotation.enable`

*Type:* boolean. *Default:* `false`. **Home only.**

Install a systemd user timer running `safix rotate --due --yes` against `safix.rotation.repository`.
The identity it runs under must decrypt without a prompt and without a card, since a unit has no terminal and no pinentry.
The timer commits locally and pushes nothing; machines receive the rotated values on their next rebuild.

#### `safix.rotation.repository`

*Type:* null or string. *Default:* `null`. **Home only.**

The absolute path of the declaring repository the verb runs in, as the unit's `WorkingDirectory`.
A string rather than a path, so the repository is not copied into the nix store at evaluation.
Enabling the timer without one is an assertion failure.

#### `safix.rotation.onCalendar`

*Type:* string. *Default:* `"daily"`. **Home only.**

When the timer fires, as `OnCalendar` takes it.
The unit is persistent, so a machine that was asleep at the hour catches up on its next boot rather than skipping the interval.

#### `safix.rotation.environment`

*Type:* attribute set of strings. *Default:* `{ }`. **Home only.**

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

#### `safix.installer.useSystemdActivation`

*Type:* boolean. *Default:* true where the host enables `systemd.sysusers` or `services.userborn`. **System only.**

Install with units instead of legacy activation scripts.
The normal installer is ordered before `sysinit.target`, so a service with default dependencies starts after its secrets are installed, and it stops at shutdown.
Identity paths must therefore be on filesystems mounted before `sysinit.target`; an identity on a later mount, such as a network filesystem, forms an ordering cycle.

#### `safix.installer.afterActivation`

*Type:* list of strings. *Default:* `[ ]`. **System only.**

Additional legacy activation steps the normal installer waits for; early identities must be available before user creation.

#### `safix.installer.afterUnits`

*Type:* list of strings. *Default:* `[ ]`. **System only.**

Additional units the normal installer waits for; these are not added to the pre-user unit, which would create a user-creation ordering cycle.

The installer runs before `sysinit.target`, so each named unit must itself run before `sysinit.target`, which for a service means default dependencies off.
Evaluation refuses a named service defined through `systemd.services` with default dependencies on; units defined elsewhere are not checked.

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

`safix.identity.deriveHostKeys` derives the ed25519 entries of `services.openssh.hostKeys`, `/etc/ssh/ssh_host_ed25519_key` by default.
nix-darwin generates declared host keys whether or not the SSH daemon is enabled, so no daemon switch is consulted.

### Hooks and owners

`restartUnits` names launchd labels, such as `org.nixos.<name>` for a `launchd.daemons.<name>`.
`reloadUnits` and `neededForUsers` are refused at evaluation.
Owner and group names are resolved in the local directory node with `dscl .`, never a network directory.
