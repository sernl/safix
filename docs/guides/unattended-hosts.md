---
title: "Unattended hosts"
---

## What you will have

This page shows you how to give a host an identity of its own, so it decrypts at boot with nobody logged in.
At the end, a machine is declared as a recipient, a service on it reads one entry, and the machine's private half is on its disk before its first activation.

## Why a host needs its own identity

A person's identity is protected by something a person supplies: a passphrase, a card, a touch.
A host that reboots at four in the morning supplies none of those.

So custody splits.
People keep passphrase-protected or hardware-backed keys, and each unattended host holds a key of its own that no person types a secret into.

An unlocked `gpg-agent` is session state.
It is gone after a reboot, and the machine's first activation after a power cut then has no way to decrypt.
A GnuPG identity is usable at system scope only when it is unlockable without a person present — see [`safix.identity.gnupgHome`](../reference/profile-options.md#safixidentitygnupghome).

## What the build proves

If the repository requires signatures, the build checks every encrypted file in each installation phase against the signers in the host configuration.
It also checks every present public output in that repository, including outputs for other people.
A missing statement or a changed file stops the build before activation, leaving the running host alone.
Someone who can edit the host configuration controls the host, including which signatures it accepts.
The build cannot detect a rollback to an older signed generation.

A pending machine can boot before its recipient is known.
Its build checks the public outputs and lists the documents by name, but its installer refuses to install anything.
Once you declare the recipient and remove `pending`, the next build checks every document the machine will install.

## Steps

1. Take the age form of the host's own ed25519 key.
   On a machine that already runs, that is its public host key:

   ```console
   $ ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub
   age1...
   ```

2. Declare the machine, and declare the service that runs on it:

   ```nix
   {
     flake.safix.machines.web = {
       recipient = "age1...";
       recipientNote = "web — the age form of its ed25519 host key";
       owner = "alice";
     };

     flake.safix.services.grafana = {
       machines = [ "web" ];
       owner = "alice";
       user = "grafana";
       group = "grafana";
     };
   }
   ```

   Or declare both in `safix.toml`:

   ```toml
   [machines.web]
   recipient = "age1..."
   recipient_note = "web — the age form of its ed25519 host key"
   owner = "alice"

   [services.grafana]
   machines = ["web"]
   owner = "alice"
   user = "grafana"
   group = "grafana"
   ```

   See [`flake.safix.machines.<name>.recipient`](../reference/declarations.md#flakesafixmachinesnamerecipient) and [`flake.safix.services.<name>.machines`](../reference/declarations.md#flakesafixservicesnamemachines).

3. Grant the host only what it needs.
   A grant to the service puts the service in the audience and lands the file under the service's account:

   ```nix
   {
     flake.safix.users.alice.sharedWith.grafana.grafana-admin-password = { };
   }
   ```

   In `safix.toml`, set `held_by = "alice"` and `shared_with = ["grafana"]` on `[profiles.default.grafana-admin-password]`.

   Grant to the machine itself only for a value no single service owns, with [`flake.safix.users.<name>.sharedWith`](../reference/declarations.md#flakesafixusersnamesharedwith) naming `web` in place of `grafana`.

4. Wire the profile.
   The system scope derives its identity from the host's own ed25519 ssh host key by default:

   ```nix
   {
     imports = [ inputs.safix.nixosModules.default ];

     safix.flake = inputs.self;
     safix.machine = "web";
   }
   ```

   See [`safix.identity.deriveHostKeys`](../reference/profile-options.md#safixidentityderivehostkeys) for what that derivation picks, and [`safix.identity.derivedHostKeys`](../reference/profile-options.md#safixidentityderivedhostkeys) for reading back what it chose.
   A host whose files are wrapped to its RSA host key, such as one migrated from agenix with no ed25519 key, adds `safix.identity.deriveHostKeyTypes = [ "ed25519" "rsa" ];`; see [RSA host keys](migrating-from-sops-nix-and-agenix.md#rsa-host-keys).
   [`examples/nixos/web.nix`](../../examples/nixos/web.nix) is a complete host wired this way.

5. Use a dedicated age key file instead where the host's ssh keys are unsuitable, or where you want the secrets identity to be rotatable apart from the ssh one:

   ```nix
   {
     safix.identity.deriveHostKeys = false;
     safix.identity.keyFile = "/var/lib/safix/identity.txt";
   }
   ```

   The recipient you declare in step 2 is then the age recipient of that file rather than of the ssh key.

6. Put the private half on the machine before its first activation.
   `safix upload web` checks the key against `machines.web.recipient` in `safix.toml` or `flake.safix.machines.web.recipient` in nix.
   Declaring a recipient mints nothing and copies nothing:

   ```console
   $ safix upload web --directory ./preseed --identity /secure/hosts/web_ed25519
   $ safix upload web --to root@web.example --identity /secure/hosts/web_ed25519
   ```

   `--directory` writes a plain tree for `nixos-anywhere --extra-files` or for installer media, and makes no connection.
   `--to` reads the key the address currently presents before it writes anything.
   A host that is to mint its own identity needs neither; see [Bringing up a new host](#bringing-up-a-new-host).
   Neither form triggers a deploy: the machine's own next rebuild activates what was written.
   See [`upload`](../reference/cli/people-and-identities.md#upload).

## Bringing up a new host

A new host has no key, so nobody can encrypt to it yet.
There are two ways to give it one, and the declarations end the same either way.

- The host makes its own identity at its first boot, and no person handles its private half.
  You declare it pending, deploy it twice, and its secrets arrive with the second deployment.
  That is the path below.
- You make the key first and put it on the disk with `safix upload --directory`, as in step 6 above.
  The host has its secrets from its first boot, at the cost of a person holding its private key for a while.
  Use it for a host that needs a secret to be reached at all: a login password, or a disk key.

### 1. Declare the host as pending

```nix title="examples/new-host/machine-pending.nix"
{
  flake.safix.machines.web = {
    owner = "alice";
    pending = true;
  };
}
```

Grant it what it will need, as you would for a host that has a key:

```nix title="examples/new-host/secrets.nix"
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    private.api-token = { };
    sharedWith.web.api-token = { };
  };
}
```

`pending` stands where the recipient will be, and declaring both is refused.
Nothing is encrypted to a pending machine, and nothing stands in for its key.
See [`flake.safix.machines.<name>.pending`](../reference/declarations.md#flakesafixmachinesnamepending).

Run `safix fix`, then set the values now or later.
They are encrypted to everyone else who may read them, here alice, and the command says who cannot yet:

```console
$ safix set alice api-token
  web is pending, so it cannot read this yet; `safix fix` admits it once flake.safix.machines.web.recipient is declared and pending is removed.
```

### 2. Write the host's whole configuration

```nix title="examples/new-host/web.nix"
{ config, inputs, ... }:
{
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.keyFile = "/var/lib/safix/identity.txt";
  safix.identity.generateKey = true;
  safix.installer.useSystemdActivation = true;

  systemd.services.api = {
    wantedBy = [ "multi-user.target" ];
    requires = [ "safix-install-secrets.service" ];
    after = [ "safix-install-secrets.service" ];
    serviceConfig.LoadCredential = "token:${config.safix.secrets.api-token.path}";
    script = ''
      test -s "$CREDENTIALS_DIRECTORY/token"
    '';
  };

  networking.hostName = "web";
  system.stateVersion = "26.05";
}
```

It evaluates and builds with every path known, before any value has been set.
Entries with `neededFor` set to `"users"`, `"initrd"` or `"bootloader"` are refused at evaluation on a pending machine.
A missing password or disk key can lock you out of the host, and no boot loader is installed while a value it reads is missing, so withhold those grants until it is enrolled.
Where the value cannot wait, do not declare the host pending: make its key first and place it with `safix upload --directory`, which refuses a machine that is still pending.

`requires` and `after` are what keep the service from starting without its secret.
They need the installer to be a unit, which `useSystemdActivation` makes it; without that option NixOS installs from an activation script unless `systemd.sysusers` or `userborn` manages its users, and there is no unit to require.

### 3. Deploy it, and expect the installation to refuse

The activation mints the identity first, and writes its recipient to `/var/lib/safix/identity.txt.pub`.
The installer then refuses with `safix::machine_pending`, prints the recipient on a line of its own, and exits non-zero before it touches the secret store.

What you see depends on how the host installs:

| | NixOS, installer unit | NixOS or Finix, activation script | nix-darwin |
| --- | --- | --- | --- |
| At boot | `safix-install-secrets.service` is failed; the host reaches its login prompt | The activation reports a failed step and boot goes on | The launchd job fails; its log is `/var/log/safix-install-secrets.log` |
| On a switch | The new configuration is active and the switch exits non-zero | The same | The activation runs to its end and exits non-zero |
| A service with `requires` and `after` on the unit | Not started: `Dependency failed for …` in the journal | Not started, on an enrolled host either: there is no such unit | launchd has no such dependency |
| A service with `wants`, or with no dependency | Started, and its secret's path does not exist | Started, and its secret's path does not exist | Started, and its secret's path does not exist |

So a service that must not run without its secret needs `requires` and `after`, or has to fail by itself when the file is missing.
Both the script and the unit leave an earlier generation of secrets as it was, so a host you mark pending again keeps the values it has.
The switch that does so stops the services that require the unit, and the others run on.

`safix check` reports the machine as `safix::check::machine_pending`, lists the files that wait for it, and exits 1 until it is enrolled.

### 4. Declare its recipient

Read it from the host, or from the refusal in its journal:

```console
$ ssh root@web cat /var/lib/safix/identity.txt.pub
age1pq1…
```

The recipient is a hybrid one of about 2,000 characters; copy it whole.
A host that is to share a raw age file with an SSH-derived recipient sets [`safix.identity.generateKeyKind`](../reference/profile-options.md#safixidentitygeneratekeykind) to `"classic"` before this first activation.
A host that uses its SSH host key instead of a key file prints that key's recipient, once sshd has made the key.

Put the recipient in place of `pending`:

```nix title="examples/new-host/machine-enrolled.nix"
{
  flake.safix.machines.web = {
    owner = "alice";
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
  };
}
```

### 5. Admit it and deploy again

```console
$ safix fix
$ safix check
```

`fix` encrypts the files that waited to the host as well; no value is typed again and no file moves.
Commit what it changed and deploy again.
That installation succeeds, and the services that required it start.

An existing key file is never replaced, and the `.pub` file is rewritten from it at every activation, so the recipient you read is always the one the host decrypts with.

## Reading the host key from a command

Where the host's SSH private key is held by something that prints it on request, such as a TPM tool or a key held in another service, name that command instead of a path:

```nix
{
  safix.identity.sshKeyCommand = [ "/run/current-system/sw/bin/host-key-print" "--ed25519" ];
}
```

The command runs as an argument vector with no shell, within [`safix.installer.timeout`](../reference/profile-options.md#safixinstallertimeout).
Its output goes from a pipe into memory and from there to `ssh-to-age` on its standard input, so the key is never in a file or an argument vector; the converted age identity is written to the identity file on the store, as a converted key file's is.
A command that fails refuses the installation with `safix::install_ssh_key_command_failed`.
Declare the machine's recipient as the age form of the key's public half, as in step 1.
See [`safix.identity.sshKeyCommand`](../reference/profile-options.md#safixidentitysshkeycommand).

## Scope the grant narrowly

A host key is unattended by construction, so it is the key an attacker with the disk gets.
What that key opens is exactly what you granted the machine and the services on it.

Grant per service rather than per machine where a service exists to hold the value.
The audience then names the service, the landed file belongs to the service's account, and a second service on the same host is not in that audience.

Removing a grant afterwards narrows future ciphertext and takes nothing back — see the revocation rule in [Custody](../concepts/custody.md).
[After removing access](after-removing-access.md) is the procedure.

## What can go wrong

- `safix::unknown_machine` — the name you passed to `upload` is not declared.
  A person's name is refused here the same way.
- `safix::machine_has_no_recipient` — the machine is declared with no recipient, so nothing wraps to it.
- `safix::machine_pending` — the host is declared pending, so its installation refused; step 4 of [Bringing up a new host](#bringing-up-a-new-host) is next.
- `safix::upload_needs_identity` — `--to` found no key presented and has no `--identity` to write.
- `safix::supplied_identity_mismatch` — the private key you passed derives a recipient the declaration does not carry.
  Nothing is written.
- `safix::presented_identity_mismatch` — the address already presents a different ed25519 key.
  `--force` together with `--identity` proceeds; both recipients are named first.
- `safix::identity_key_file_unreadable` — the installer found the configured identity path absent or unreadable, and refused before decrypting.
- `safix: the installation was stopped after safix.installer.timeout` — the installer waited on something nobody answered, such as a key agent asking for a passphrase, and was stopped; the store keeps its previous generation.
  See [`safix.installer.timeout`](../reference/profile-options.md#safixinstallertimeout).

Every code is listed in [Refusals](../reference/refusals.md).
