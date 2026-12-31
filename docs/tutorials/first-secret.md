---
title: "Your first secret"
---

This is the NixOS tutorial.
Without Nix, start with [a Linux server](../guides/servers-without-nix.md), [a Mac](../guides/macs-without-nix.md) or [a project with a `.env` file](first-secret-without-nix.md).
For Debian or Ubuntu with Nix managing services, use [System Manager](../guides/system-manager.md).

## What you will have at the end

This lesson takes a plain NixOS flake to a running grafana that reads a password you typed and a key safix minted, and then delivers the same values to a person's home-manager profile.

You will declare one person, `alice`, one host, `web`, and two entries, `grafana-admin-password` and `grafana-secret-key`.
No flake-parts is involved at any point.

You need a flake with at least one `nixosConfigurations` output, a git repository around it, and a terminal on a machine where you can run `nixos-rebuild`.
Every `safix` command below runs inside that repository; `nix shell github:sernl/safix#safix` puts the command on your `PATH`.

Every nix block below is a region of a file under [`examples/tutorial/`](../../examples/tutorial), a flake this repository evaluates, and the block's title names that file.
The file holds the whole text, so open it where a block alone leaves you unsure where a line goes.

## Step 1: add the input, and bind the declarations once

```nix title="examples/tutorial/flake.nix#inputs"
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";

    safix.url = "path:../..";
  };
```

Outside this repository the input is `safix.url = "github:sernl/safix";`.
home-manager is here because Step 9 uses it; a tree that stops at Step 8 drops both of its lines and its module below.

```nix title="examples/tutorial/flake.nix#outputs"
  outputs =
    { nixpkgs, home-manager, ... }@inputs:
    {
      safix.lib = inputs.safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        specialArgs = { inherit inputs; };
        modules = [
          ./hosts/web.nix
          home-manager.nixosModules.home-manager
        ];
      };
    };
```

`safix.lib` is the one flake output safix reads.
Every `safix` command evaluates an attribute under it, so a flake without it is refused with `safix::nix_eval_failed` before anything else happens.
The host reads the same output in Step 4, so the declarations are evaluated in one place.

`mkVault` takes `modules` and `root`.
It evaluates those modules together with safix's own resolver and returns the result a flake-parts flake would find at `flake.safix.lib`.
Declarations passed through `modules` merge the way an `imports` list does, so they may be spread over several files.

`specialArgs` is how `inputs` reaches the host module.

```console
$ nix flake lock
```

The lock file gains entries for safix and home-manager.

## Step 2: declare the entry

Declarations live in a module of their own, `secrets.nix` beside `flake.nix`.
This file is everything safix knows about your fleet.

```nix title="examples/tutorial/secrets.nix#declare"
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    recipientNote = "alice — her workstation's software identity";

    private."grafana-admin-password" = { };
    sharedWith.web."grafana-admin-password" = { };
  };

  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    recipientNote = "web — the host running grafana";
    owner = "alice";
  };
```

`private."grafana-admin-password"` says the entry exists and that alice holds it.
`sharedWith.web` hands that one name to the machine, so the file is encrypted to alice and to `web` and to nobody else.

Both `recipient` values are placeholders for now.
The next step prints the first, and the second is the age form of the host's own SSH key.

`secrets.nix` is a new file, and nix reads a flake in a git repository from the files git tracks, so add it:

```console
$ git add secrets.nix
```

## Step 3: mint alice's identity

Run this as alice, on her own machine.

```console
$ safix keygen
```

It appends a new age identity to `~/.config/sops/age/keys.txt`, then prints the public recipient and the line to paste it into; the private half is not printed.
Run by anyone whose login is not `alice`, it refuses with `safix::keygen_for_someone_else`, because minting her identity in your key file would put her private key in your hands.

The identity is post-quantum hybrid whichever age is installed, because `keygen` asks `age-keygen` for that kind by name; its recipient begins `age1pq1` and runs to about 2,000 characters, and every reader of a file encrypted to it needs age 1.3.0 or sops 3.12.0 or later.
`safix keygen --kind age --classic` mints a classic X25519 identity instead, which a raw age file shared with a machine needs.

Paste the recipient into `flake.safix.users.alice.recipient`.

```console
$ ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub
```

This prints one line, the age recipient of the host's ed25519 SSH host key.
Paste it into `flake.safix.machines.web.recipient`.

Minting an identity does not enrol it.
Until the public half is in a declaration, nothing is encrypted to it; see [Custody](../concepts/custody.md).

## Step 4: point the host at the declarations

```nix title="examples/tutorial/hosts/web.nix#bind"
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.deriveHostKeys = true;

  networking.hostName = "web";
  services.openssh.enable = true;
```

[`safix.flake`](../reference/profile-options.md#safixflake) reaches the `safix.lib` output Step 1 wrote, and [`safix.lib`](../reference/profile-options.md#safixlib) defaults to it.
The host evaluates no declarations of its own.

[`safix.machine`](../reference/profile-options.md#safixmachine) selects the declared machine this configuration serves.

[`safix.identity.deriveHostKeys`](../reference/profile-options.md#safixidentityderivehostkeys) is on by default and written here to be visible.
It derives the identity from the ed25519 entries of `services.openssh.hostKeys` when no identity is named explicitly, and it needs `services.openssh.enable` or `services.openssh.generateHostKeys` for those keys to exist.

Nothing outside the `safix.*` namespace is set for safix's benefit here; see the namespace rule in [The model](../concepts/model.md).

## Step 5: write the recipient policy

```console
$ safix fix
```

It writes `.sops.yaml` from the declarations and re-wraps each existing file to the audience that policy declares, printing what it touched and committing nothing.
On a fresh tree no encrypted file exists yet, so it writes the policy and names the file still to be created; the next step creates it.

Read the diff, then commit it.
sops reads `.sops.yaml` off disk, and that file decides whom a new file is encrypted to.

## Step 6: write the value

```console
$ safix set alice grafana-admin-password
```

It prompts twice without echoing, writes the value into the file the declarations place that name in, then commits that file and a timestamp record of the write, `state/safix/definitions/alice/grafana-admin-password.stamps`, and nothing else.

The file it wrote is `secrets/safix/shared/alice,web/secrets.yaml`, under the key `grafana-admin-password`.
You chose neither: the audience picked the directory and the name picked the key; see [Storage layout](../concepts/storage-layout.md).

```console
$ safix list alice
```

One row per name alice holds: where it came from, whether one value serves every carrier, whether it has a generator, and the key it is read under.
Three more columns follow: when the value was created and last updated, the file serving it, and how long it has before its rotation deadline.
The last of those reads `-`, because nothing yet says this value expires.

Say how long it may live.
A policy is an interval named once, and an entry opts in by naming it.
Add this to `secrets.nix`:

```nix title="examples/tutorial/secrets.nix#rotation"
  flake.safix.rotation.quarterly.every = "90d";

  flake.safix.users.alice.private."grafana-admin-password".rotation = "quarterly";
```

`safix list alice` now counts the value down from ninety days.
Once that passes, `safix check` reports it and names `safix set` as the remedy, because no generator can mint a password a person chose.
[Rotating secrets](../guides/rotating-secrets.md) covers generated values, the `rotate` verb and the timer that runs it.

```console
$ safix check
```

It prints one line saying there is no drift and exits with status zero.
Anything else is drift, and each finding prints the command that resolves it.

## Step 7: a value nobody types

grafana encrypts data in its database with a secret key, and NixOS refuses to build a host that enables grafana without one.
Nobody needs to know that key, so safix mints it.
Add this to `secrets.nix`:

```nix title="examples/tutorial/secrets.nix#generator"
  flake.safix.users.alice.private."grafana-secret-key".generator.type = "hex";
  flake.safix.users.alice.sharedWith.web."grafana-secret-key" = { };
```

`type = "hex"` mints 32 random bytes from the operating system and stores them as 64 hexadecimal characters; no script runs.
The entry has the same audience as the password, so it lands in the same file and `.sops.yaml` does not change.
It names no rotation policy, because grafana cannot re-encrypt its data under a new key.

```console
$ safix generate alice
```

It mints every value alice holds that has a generator and no value yet, and commits the file, the timestamp record and a record of the generator's definition.
The other types, from passwords to SSH keys, are listed in [Generators](../guides/generators.md#typed-generators).

## Step 8: rebuild, and read the values in a service

Add the service to `hosts/web.nix`:

```nix title="examples/tutorial/hosts/web.nix#service"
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

```console
$ sudo nixos-rebuild switch --flake .#web
```

The switch decrypts both values with the host key and installs them at `/run/safix/grafana-admin-password` and `/run/safix/grafana-secret-key`, which is what `config.safix.secrets.<name>.path` evaluates to.
Each lands owned by root with mode `0400`, in a store on ramfs or on tmpfs mounted without swap; a host that hibernates still writes that memory to its resume device, as [Threat model](../concepts/threat-model.md#hibernation-and-copies-of-memory) says.
systemd reads both before dropping privileges and copies them into `/run/credentials/grafana.service/`, which is where the `$__file{}` settings point, and grafana starts with the password you typed.

Adding `restartUnits = [ "grafana.service" ]` to an entry's declaration makes the installer restart the unit whenever that value changes; see [Templates and services](../guides/templates-and-services.md).

## Step 9: the same values in alice's home profile

A person's custody does not depend on the host, so the same declarations serve alice's own profile.
home-manager's NixOS module is already in the flake's module list from Step 1; give alice an account and a profile in `hosts/web.nix`:

```nix title="examples/tutorial/hosts/web.nix#home"
  users.users.alice.isNormalUser = true;

  home-manager.extraSpecialArgs = { inherit inputs; };
  home-manager.users.alice = ../home/alice.nix;
```

home-manager takes alice's home directory from her account, which is why the account is declared here.

```nix title="examples/tutorial/home/alice.nix#bind"
  imports = [ inputs.safix.homeModules.safix ];

  safix.flake = inputs.self;
  safix.user = "alice";
  safix.identity.keyFile = "/home/alice/.config/sops/age/keys.txt";
```

The profile reaches the same `safix.lib` output the host does, so the declarations are still evaluated once.
[`safix.user`](../reference/profile-options.md#safixuser) selects the declared person, and defaults to the profile's own username.
[`safix.identity.keyFile`](../reference/profile-options.md#safixidentitykeyfile) is the file `safix keygen` appended to, as a string rather than a nix path: a nix path would copy the identity into the world-readable store.

The hostname comes from the enclosing system configuration.
A standalone home-manager profile has none to read, so it sets [`safix.hostname`](../reference/profile-options.md#safixhostname) itself.

```console
$ sudo nixos-rebuild switch --flake .#web
```

alice's home activation refuses before it links anything when her key file is absent or unreadable.
Otherwise it installs both values under her own runtime directory, `$XDG_RUNTIME_DIR/safix/`, decrypted with her identity.

## Where to go next

To give another service the same kind of access on a different system, [compare the installation methods](../reference/platforms.md).

For an unattended host with no person on it, read [Unattended hosts](../guides/unattended-hosts.md).

For script generators, prompts and values derived from other values, read [Generators](../guides/generators.md).

For what to do when alice leaves, read [After removing access](../guides/after-removing-access.md).

For putting the fleet's values on a schedule, read [Rotating secrets](../guides/rotating-secrets.md).

For the flake-parts route, read [flake-parts](../guides/flake-parts.md).
