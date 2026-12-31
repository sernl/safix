---
title: "Bundles and hosts"
---

See [Linux servers](../../guides/servers-without-nix.md) and [Macs](../../guides/macs-without-nix.md) for setup and service ordering.
Only accept bundles from trusted administrators: a manifest controls where values are written and which programs run.
Hashes detect corruption; they do not authenticate the sender.

## bundle

```text
safix bundle <name> --output DIR [--user [--machine NAME]]
```

Resolve the named machine from the project's declarations, check the manifest and encrypted documents and prepare a directory without decrypting any values.
For a flake, the operator evaluates `safix.lib.installation` with Nix; the target needs neither Nix nor a checkout.
Only [machine declarations](../declarations.md#machine-installation) apply, not host-local profile settings.

### Options

`--output` names a new directory.
`--user` selects a person instead of a machine.
`--machine` applies machine and tag overrides to that person's entries.

### What it writes

`bundle.json`, `manifest.json` and the selected encrypted documents named by their SHA-256 digests.
The manifest, names and template text are public information.
Keep secret values out of identity command arguments.
`deploy` displays identity commands and their arguments, nondefault destinations and units to restart or reload before sending anything.
Nothing is committed.

### Exit status

The [common status](../cli.md#exit-status).

### Refusals

Invalid declarations, duplicate destinations, missing keys or documents and an existing output directory stop the build.
For a configured SSH conversion, install `ssh-to-age` or declare the SSH public line directly and run `safix fix`.

## deploy

```text
safix deploy <name> --to [USER@]HOST [--user [--machine NAME]]
```

Build the same bundle and stream it over SSH to the configured target.

### Options

`--to` is an SSH address, not an option string.
Configure the port, client identity and host alias in your SSH configuration.
Host key checking is strict.
`--user` and `--machine` select entries as for `bundle`.
The remote command runs as the login user for a user deployment, as root for `root@HOST`, otherwise through `sudo -n`.

### What it writes

The receiving machine installs the bundle as for `host update`.
Nothing is committed.

### Exit status

The [common status](../cli.md#exit-status).
If the SSH connection breaks after transfer, check `host status` before retrying.

### Refusals

The same as `bundle` and `host update`, plus SSH failures.

## host

```text
safix host setup <name> [--from DIR] [--user [--machine NAME]] [--generate-key] [--yes]
                 [--initrd-identity PATH --accept-unencrypted-identity]
                 [--rotate DIR] [--allow-disk-store]
safix host setup|remove --user-store NAME [--yes]
safix host update [name] --from DIR [--user [--machine NAME]]
safix host status|rollback [--user]
safix host remove [--user] [--yes]
```

`setup` registers boot or login installation.
`update` installs from a bundle directory or a trusted checkout with `safix.toml`.
For a checkout, safix reads declarations and ciphertext directly, without running git, filters or Nix.
A flake or a project selecting the Nix resolver needs a bundle from a trusted workstation instead.
The installing account must own the checkout, any nested vault and all files read, with no group or other write access and no links.
Ancestors may also belong to root.
For a machine, use `sudo install -d -m 700 /root/safix-source` and `sudo git clone --recurse-submodules <trusted-url> /root/safix-source`.
Alternatively, build a bundle as an ordinary user and review it before `sudo safix host update --from <bundle>`.
`setup --from` and `update --from` display the same actions as `deploy` before applying them.
`status` reports the selected and previous bundle without decrypting values.
`rollback` reinstalls the previous bundle, exchanging the two selections.
`remove` unregisters installation and removes the bundles and runtime files, but does not stop consumers or revoke their cached values.

### Options

- `name` pins one machine, or one person with `--user`, before any bundle can arrive.
  Pin `--machine` at setup too when using machine-specific overrides for that person.
  To change either name, remove the installation and run setup again.
- `--from` on setup checks a source against the identity before registration; it is not a deployment.
- `--generate-key` creates an age identity and displays the recipient.
- `--yes` confirms setup or removal after the preview.
- `--user` selects a user service on systemd or a login agent on macOS.
  `--machine` on a pull selects overrides as for `bundle`.
- `--rotate DIR` schedules daily `safix rotate --due --yes` in a user's clone.
- `--user-store NAME` on macOS administers only the named local user's tmpfs.
  `--allow-disk-store` on a Mac user's setup explicitly permits a disk-backed store instead.
- `--initrd-identity PATH` and `--accept-unencrypted-identity` authorize embedding a separate age identity in Linux boot images.
  Read the [boot requirements](../../guides/servers-without-nix.md#early-boot) first.

### What it writes

System state lives in `/var/lib/safix` on Linux and `/var/db/safix` on macOS.
User state lives in `~/.local/state/safix/host`.
Setup records the service definitions and their hashes; a generated `identity.txt` survives removal.
If setup stops after creating its record, run `safix host remove` and repeat setup.
If it stops before creating the record, repeat setup directly.
A deployment keeps the current and previous encrypted bundles and uses a third slot for staging.
The runtime service store is reached through `/run/safix` on Linux or `/var/run/safix` on macOS, or `safix` below the user's runtime directory.
A hook failure after publication does not undo publication.
Nothing is committed.

### Exit status

The [common status](../cli.md#exit-status).
An unconfigured status query succeeds.

### Refusals

`safix::document_operation` reports host failures including concurrent changes, edited service files, unsupported bundle versions and missing tools.
An incomplete transfer does not select a new bundle.
After interruption, restart the service to reinstall the selected bundle.
Missing identities, invalid manifests and installation failures can also raise [installer refusals](../refusals.md).
