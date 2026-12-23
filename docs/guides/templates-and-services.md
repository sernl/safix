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
A template takes `path`, `mode`, `owner` and `group` as an entry does.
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

## Values needed before accounts exist

A password file read while users are being created cannot wait for the ordinary install.
Mark the entry with `neededForUsers = true`, for example `flake.safix.users.alice.private.login-hash.neededForUsers = true;`; the field is described in [Declarations](../reference/declarations.md).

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

## What can go wrong

- A placeholder naming an entry this profile does not resolve refuses before anything is promoted, as do a path traversal and two outputs colliding on one path.
- A profile bound to declarations that names neither a person nor a host refuses, naming the option that is unset.
- `safix::manifest_key_missing` — a document the manifest names does not hold a key the manifest declares.
- `safix::manifest_owner_unknown` and `safix::manifest_group_unknown` — the account or group named on an entry does not resolve on this host.
- `safix::manifest_mode_unparsable` — a mode is not an octal string.
- `safix::identity_key_file_unreadable` — the configured identity was absent or unreadable, checked before anything is decrypted.
- `safix::install_decrypt_failed` — the identity is readable and is not a recipient of the document.
- An installation still running after [`safix.installer.timeout`](../reference/profile-options.md#safixinstallertimeout) seconds is stopped, and the store keeps its previous generation.

Every code is listed in [Refusals](../reference/refusals.md).
