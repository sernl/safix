---
title: "flake-parts"
---

## What you will have

This page builds a flake-parts flake in the dendritic pattern: every file under `modules/` is a flake-parts module, and each one implements one feature.
At the end the flake publishes `safix.lib`, a NixOS host reads it, and no file lists another.

The flake-parts route is fully supported.
It produces the same `safix.lib` a plain flake gets from `mkVault`, so the declarations, the encrypted files and the generated policy are identical between the two.

Every block below is a whole file of [`examples/nixos-dendritic/`](../../examples/nixos-dendritic), which this repository evaluates.
It declares the same person, host and password as [`examples/nixos/`](../../examples/nixos), the plain flake the [README](../../README.md#nixos) walks.

## Steps

### Load the modules

The flake hands every file under `modules/` to flake-parts through [import-tree](https://github.com/vic/import-tree):

```nix title="examples/nixos-dendritic/flake.nix"
{
  description = "safix with the dendritic pattern: every file under ./modules is a flake-parts module";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    import-tree.url = "github:vic/import-tree";
    safix.url = "path:../..";
  };

  outputs = inputs: inputs.flake-parts.lib.mkFlake { inherit inputs; } (inputs.import-tree ./modules);
}
```

Outside this repository the input is `safix.url = "github:sernl/safix";`.
A new file under `modules/` is loaded without an edit anywhere else.

### Give hosts a place in the top-level configuration

`nixos.base` is a module every host imports, and each `nixos.hosts.<name>` becomes `nixosConfigurations.<name>`:

```nix title="examples/nixos-dendritic/modules/nixos.nix"
# NixOS hosts as values of the top-level configuration: `nixos.base` goes
# into every host, and each `nixos.hosts.<name>` becomes
# `nixosConfigurations.<name>`.
{
  config,
  inputs,
  lib,
  ...
}:
{
  options.nixos = {
    base = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
    };
    hosts = lib.mkOption {
      type = lib.types.lazyAttrsOf lib.types.deferredModule;
      default = { };
    };
  };

  config.flake.nixosConfigurations = lib.mapAttrs (
    name: host:
    inputs.nixpkgs.lib.nixosSystem {
      modules = [
        config.nixos.base
        host
        { networking.hostName = name; }
      ];
    }
  ) config.nixos.hosts;
}
```

These two options are this example's own, not safix's; name them as your tree already does.

### Add safix

`flakeModules.default` declares the `flake.safix.*` namespace and publishes `safix.lib`, and every host gets the NixOS module bound to this flake:

```nix title="examples/nixos-dendritic/modules/safix.nix"
# safix itself: the declarations namespace at the top level, and the module
# that installs what a host holds in every host.
{ inputs, self, ... }:
{
  imports = [ inputs.safix.flakeModules.default ];

  nixos.base = {
    imports = [ inputs.safix.nixosModules.safix ];
    safix.flake = self;
  };
}
```

[`safix.flake`](../reference/profile-options.md#safixflake) reaches the `safix.lib` output.
Where a host reaches the declarations some other way, set [`safix.lib`](../reference/profile-options.md#safixlib) directly.

### Declare the person and the host

Each is declared in its own file:

```nix title="examples/nixos-dendritic/modules/alice.nix"
{
  flake.safix.users.alice.recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
}
```

```nix title="examples/nixos-dendritic/modules/web.nix"
# The host web: its recipient, and its NixOS configuration.
{
  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    owner = "alice";
  };

  nixos.hosts.web = {
    nixpkgs.hostPlatform = "x86_64-linux";
    safix.machine = "web";

    # sshd creates the ed25519 host key the host decrypts with.
    services.openssh.enable = true;
    system.stateVersion = "26.05";
  };
}
```

Declarations merge, so a person or a host can be declared across as many files as you like.
safix finds them through the module system and reads no path, file name or directory to do it.

### Declare a feature

The service and the secret it reads share one file:

```nix title="examples/nixos-dendritic/modules/paperless.nix"
# paperless on web, and the admin password it reads.
{
  flake.safix.users.alice = {
    private.paperless-admin-password.restartUnits = [ "paperless-scheduler.service" ];
    sharedWith.web.paperless-admin-password = { };
  };

  nixos.hosts.web =
    { config, ... }:
    {
      services.paperless.enable = true;
      services.paperless.passwordFile = config.safix.secrets.paperless-admin-password.path;
    };
}
```

Deleting this file removes the service, the entry and the grant together.

### Check the declarations

safix's checks over the declarations join `nix flake check`:

```nix title="examples/nixos-dendritic/modules/checks.nix"
# safix's checks over the declarations, run by `nix flake check`.
{ config, ... }:
{
  systems = [ "x86_64-linux" ];

  perSystem =
    { pkgs, ... }:
    {
      checks = config.flake.safix.lib.mkChecks pkgs { };
    };
}
```

With no arguments `mkChecks` returns checks over the declarations alone.
`committedPolicy = ./.sops.yaml` adds a check that fails while the committed and the generated policy differ, naming `safix fix`.
`materializations` adds the path-collision check over the configurations you hand it.

### Write the policy and the value

With the tree in a new directory and `safix.url = "github:sernl/safix";`, make it a git repository, because nix reads a flake in a git repository from the files git tracks, and mint alice's identity:

```console title="examples/nixos-dendritic/walk.sh#identity"
$ git init && git add .
$ safix keygen --kind age
```

`keygen` prints alice's recipient, and on web `ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub` prints the host's.
Put them in `modules/alice.nix` and `modules/web.nix` in place of the example ones, then write the policy and the value:

```console title="examples/nixos-dendritic/walk.sh#value"
$ safix fix
$ git add . && git commit -m "web: declarations and recipient policy"
$ safix set alice paperless-admin-password
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

`set` asks for the value twice with echo off, so it is in no argument and no shell history.
Then, on web, from a clone of the repository, `sudo nixos-rebuild switch --flake .#web` installs it.

## Projecting from a registry you already have

safix reads no option outside its own namespace; see the namespace rule in [The model](../concepts/model.md).
Where your tree already keeps a registry of people or hosts, write one module that maps it into [`flake.safix.users`](../reference/declarations.md#flakesafixusers) or `flake.safix.machines` with `lib.mapAttrs`.
`flake.safix.users` carries custody alone, so a person can exist in your registry and hold nothing here.

## What can go wrong

- `safix::nix_eval_failed` — the declarations did not evaluate.
  The nix error is passed through.
- `safix::nix_schema_mismatch` — the projection evaluated to a shape this build does not read, which is what a mismatched safix input looks like.
- `safix::no_declaration_file` — a command that edits declarations found no module file to edit.
- A module that declares an option outside safix's namespace is refused when it is passed to `mkVault`; under flake-parts the top-level configuration declares its own options, as `modules/nixos.nix` does.
- A host bound to the declarations that names neither a person nor a machine refuses, and one that names either while bound to nothing refuses naming `safix.flake`.

Every code is listed in [Refusals](../reference/refusals.md).
