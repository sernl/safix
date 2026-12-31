# safix

safix keeps secrets encrypted in git with [sops](https://github.com/getsops/sops) and [age](https://age-encryption.org).
You declare who can read each value, and safix writes the recipient policy in `.sops.yaml`.
It can give a password to a service at boot, install a token for one account at login or pass a value to just one command.

| Where do you need the value? | Start here |
| --- | --- |
| Debian, Ubuntu, Fedora, Arch or Alpine without Nix | [Install for a service or one user](docs/guides/servers-without-nix.md) |
| A Mac without Nix | [Install at boot or login](docs/guides/macs-without-nix.md) |
| NixOS | [Give Grafana a password](docs/tutorials/first-secret.md) |
| A project or CI job, without installing a service | [Move a `.env` file into encrypted storage](docs/tutorials/first-secret-without-nix.md) |
| Other Nix configurations | [System Manager](docs/guides/system-manager.md), [nix-darwin](docs/guides/nix-darwin.md), [home-manager](#home-manager) or [Finix](#finix) |

[Compare platforms](docs/reference/platforms.md) or [upgrade from 0.8](docs/guides/upgrading-to-0-9.md).

## Install

For a machine service, follow the [Linux](docs/guides/servers-without-nix.md) or [Mac](docs/guides/macs-without-nix.md) instructions for installing tools under administrator control.
The commands below install the CLI for your own use.

### Installing without Nix

| Platform | Install |
| --- | --- |
| Debian or Ubuntu | [Download and verify the `.deb`](docs/guides/install-linux-packages.md), then `sudo apt install "./$file"` |
| Fedora | [Download and verify the `.rpm`](docs/guides/install-linux-packages.md), then `sudo dnf install "./$file"` |
| Apple silicon or Linux with [Homebrew](docs/guides/install-homebrew.md) | `brew tap sernl/safix https://github.com/sernl/safix` then `brew install sernl/safix/safix` |

The Linux packages start with 0.10.0.
Install [SOPS and a suitable age version](docs/guides/install-linux-packages.md) separately unless using Homebrew.
For other Linux systems and manual installs on Apple silicon, [verify the release archive](docs/guides/verifying-a-release.md) before extracting it:

```console
$ version=0.9.1 target=x86_64-unknown-linux-musl
$ base=https://github.com/sernl/safix/releases/download/v$version
$ curl -fLO "$base/safix-$version-$target.tar.gz"
$ curl -fLO "$base/SHA256SUMS"
$ grep " safix-$version-$target.tar.gz\$" SHA256SUMS | sha256sum --check -
$ tar -xzf "safix-$version-$target.tar.gz"
$ install -m 755 "safix-$version-$target/safix" ~/.local/bin/safix
```

The other targets are `aarch64-unknown-linux-musl` and `aarch64-apple-darwin`.
Elsewhere, cargo builds it with Rust 1.99 or later:

```console
$ cargo install --locked --git https://github.com/sernl/safix --tag v0.9.1 --bin safix safix
```

The standalone command runs `sops`, `age`, `age-keygen` and `git` from your `PATH`.
It is tested against sops 3.13.3, git 2.56.0, and age 1.3.2 and 1.4.0; GnuPG identities need GnuPG 2.4.9 or later.

### Installing with Nix

The flake's `safix` package includes the versions of sops and age it is tested against:

```console
$ nix profile install github:sernl/safix/v0.9.1#safix
```

## Four ways in

The four paths below follow one person, alice.
On NixOS she gives the host `web` a password for paperless; the dendritic path declares the same thing one feature per file; home-manager installs a token for alice herself; and without Nix she runs her own project.
Each sample is a complete tree under [`examples/`](examples), evaluated or run by this repository's checks, and each block below is a file from it.

### NixOS

[`examples/nixos/`](examples/nixos) is a plain flake with one host and no flake-parts.
`mkVault` turns the declarations into the `safix.lib` output that every `safix` command reads:

```nix title="examples/nixos/flake.nix"
{
  description = "safix on NixOS: one host, one secret, one service";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    safix.url = "path:../..";
  };

  outputs =
    inputs@{ nixpkgs, safix, ... }:
    {
      # Every `safix` command reads this output.
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        specialArgs = { inherit inputs; };
        modules = [ ./web.nix ];
      };
    };
}
```

Outside this repository the input is `safix.url = "github:sernl/safix";`.
The declarations say alice holds the password and grants it to `web`, so it is encrypted to both of them:

```nix title="examples/nixos/secrets.nix"
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    private.paperless-admin-password.restartUnits = [ "paperless-scheduler.service" ];
    sharedWith.web.paperless-admin-password = { };
  };

  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    owner = "alice";
  };
}
```

The host names the machine it is and hands the installed path to the service:

```nix title="examples/nixos/web.nix"
{ config, inputs, ... }:
{
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";

  services.paperless.enable = true;
  services.paperless.passwordFile = config.safix.secrets.paperless-admin-password.path;

  # sshd creates the ed25519 host key the host decrypts with.
  services.openssh.enable = true;
  networking.hostName = "web";
  system.stateVersion = "26.05";
}
```

A real host also imports its hardware configuration.
Copy the three files into a new directory with `safix.url = "github:sernl/safix";`, and make it a git repository, because nix reads a flake in a git repository from the files git tracks.
Then mint alice's identity:

```console title="examples/nixos/walk.sh#identity"
$ git init && git add .
Initialized empty Git repository in /home/alice/web/.git/
$ safix keygen --kind age
Public recipient: age1pq1…
Private identity: /home/alice/.config/sops/age/keys.txt
Declare the public recipient for your safix user; keep an independently verified encrypted backup.
```

The recipient is a hybrid post-quantum one of about 2,000 characters, shortened here; copy the whole of yours.
`keygen` mints a new identity each time it runs; if you already hold one, `safix keygen --show` prints its recipient instead.

On web, `ssh-to-age` prints the host's recipient, read from its SSH host key:

```console
$ ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub
```

Put the two recipients in `secrets.nix` in place of the example ones, then write the policy and the value:

```console title="examples/nixos/walk.sh#value"
$ safix fix
$ git add . && git commit -m "web: declarations and recipient policy"
$ safix set alice paperless-admin-password
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

`fix` writes `.sops.yaml` from the recipients.
`set` asks for the value twice with echo off, so it is in no argument and no shell history, then encrypts it into `secrets/safix/shared/alice,web/secrets.yaml` and commits it.
Then, on web, from a clone of the repository:

```console
$ sudo nixos-rebuild switch --flake .#web
```

On the switch the host decrypts the value with its own SSH host key and installs it at `/run/safix/paperless-admin-password`, readable by root alone.
[Your first secret](docs/tutorials/first-secret.md) walks this path step by step, and [Unattended hosts](docs/guides/unattended-hosts.md) says how a host's identity works.

### NixOS with the dendritic pattern

[`examples/nixos-dendritic/`](examples/nixos-dendritic) is the same host in a flake-parts flake where every file under `modules/` is a flake-parts module, loaded with [import-tree](https://github.com/vic/import-tree).
One file imports safix's flake module and adds the NixOS module to every host:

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

Each feature then declares its secret beside the configuration that reads it:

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

The commands are the ones above, with alice's recipient in `modules/alice.nix` and web's in `modules/web.nix`.
The flake-parts route is fully supported, and [flake-parts](docs/guides/flake-parts.md) walks the whole tree and its commands.

### home-manager

[`examples/home-manager/`](examples/home-manager) installs a value for alice herself, decrypted with her own identity.
The same profile is built standalone, for any Linux with Nix, and inside NixOS as a home-manager NixOS module.
This entry lands where alice's `nix.conf` includes it:

```nix title="examples/home-manager/secrets.nix"
{
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";

    # One line, `access-tokens = github.com=<token>`, installed where alice's
    # nix.conf includes it.
    private.nix-access-tokens.path = home: "${home.home.homeDirectory}/.config/nix/access-tokens.conf";
  };
}
```

```nix title="examples/home-manager/alice.nix"
{
  config,
  lib,
  pkgs,
  ...
}:
{
  # A string, not a nix path: a nix path would copy the key into the store.
  safix.identity.keyFile = "${config.home.homeDirectory}/.config/sops/age/keys.txt";

  # nix reads alice's GitHub token from the installed file. Inside NixOS,
  # home-manager already sets the package.
  nix.package = lib.mkDefault pkgs.nix;
  nix.extraOptions = "!include ${config.safix.secrets.nix-access-tokens.path}";

  home.username = "alice";
  home.homeDirectory = "/home/alice";
  home.stateVersion = "26.05";
}
```

In a new directory holding the three files, with `safix.url = "github:sernl/safix";`, mint alice's identity:

```console title="examples/home-manager/walk.sh#identity"
$ git init && git add .
$ safix keygen --kind age
```

Put the recipient it prints in `secrets.nix` in place of the example one, then write the policy and the value:

```console title="examples/home-manager/walk.sh#value"
$ safix fix
$ git add . && git commit -m "alice: declarations and recipient policy"
$ safix set alice nix-access-tokens
$ safix check
safix: no drift. The policy, the recipients and the values all agree with the declarations.
```

The value `set` asks for is the whole line nix reads, `access-tokens = github.com=<token>`, typed with echo off so the token is in no shell history.
Then build the profile:

```console
$ home-manager switch --flake .#alice
```

The standalone profile also sets `safix.hostname`, which inside NixOS comes from the host.
The value is installed only if alice's identity file is present and readable; home-manager refuses the switch otherwise.

### Without Nix

A project without Nix declares its names in `safix.toml`.
Minting the default hybrid identity needs age 1.3.0 or later, and reading the resulting sops files needs sops 3.12.0 or later.
With older tools, add `--classic` to `safix init` below.
From a `.env` file that git ignores, three commands bring the values into git, encrypted, and start a program with them:

```console title="examples/without-nix/walk.sh#init"
$ safix init --from .env --user alice
```

```console title="examples/without-nix/walk.sh#import"
$ safix import .env --delete-source
```

```console title="examples/without-nix/walk.sh#only"
$ safix run --only api_token -- sh -c 'echo "${DATABASE_URL:-unset} ${API_TOKEN:+set}"'
```

`init` writes `safix.toml` with the names alone, mints alice an identity if this machine has none, writes `.sops.yaml` and commits both.
`import` encrypts each value, commits it, and deletes `.env` after asking.
`run` gives just `API_TOKEN` to the shell, which reports `unset set` without printing the token.
Use an environment that does not already contain either variable.
[Your first secret without Nix](docs/tutorials/first-secret-without-nix.md) shows every command with its output.
To install the same token at boot, grant the machine access to `API_TOKEN` in that project's default profile and follow the [Linux](docs/guides/servers-without-nix.md#give-the-server-one-value) or [Mac](docs/guides/macs-without-nix.md#install-for-the-machine) example, using `api_token` wherever it names the entry `token`.

### System Manager

On Debian, Ubuntu and other Linux distributions where Nix manages systemd services, import `systemManagerModules.safix`.
The [System Manager guide](docs/guides/system-manager.md) walks through [a backup service](examples/system-manager) that receives its password at boot and on each switch.

### nix-darwin

A Mac imports `darwinModules.safix` and receives what its machine holds; [`examples/nix-darwin/`](examples/nix-darwin) has one Mac, one secret and the launchd daemon that reads it, and [nix-darwin](docs/guides/nix-darwin.md) walks it.

### Finix

A [Finix](https://github.com/finix-community/finix) host imports `finixModules.safix` and declares the same `safix.*` options, except the few [Profile options](docs/reference/profile-options.md#finix) names.

## Syncing with other stores

A mapping under `flake.safix.<target>` or in `safix.toml` ties one entry to one item of another store, and `safix sync` brings the two together through that store's own command.
The targets include KeePassXC, `pass`, 1Password, Bitwarden, cloud secret managers and Kubernetes, and some can only be read or only be written.
[Syncing to password managers](docs/guides/syncing-password-managers.md) explains the modes, and [the documentation index](docs/index.md#guides) has a guide for each store.

## What is protected

Someone who holds none of the identities of a value's audience learns no value from the repository.
They do learn the entry names, which files exist, every recipient and the commit history.
Outside the repository, plaintext exists only where safix installs or delivers a value, such as the store on a host, the environment of a process started by `safix run`, or a store an entry is synced to.
Removing someone from an audience falls under the revocation rule in [Custody](docs/concepts/custody.md), and [After removing access](docs/guides/after-removing-access.md) is the procedure.
[Threat model](docs/concepts/threat-model.md) states each surface in full.
[`SECURITY.md`](SECURITY.md) says how to report a problem privately.

## Where to go next

[The documentation index](docs/index.md) lists every tutorial, guide, concept and reference page.
[Inspectable recipients](docs/guides/inspectable-recipients.md) says when to choose SOPS over raw age.
[`examples/README.md`](examples/README.md) describes every tree under `examples/`, and [`CONTRIBUTING.md`](CONTRIBUTING.md) how to work on this repository.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
