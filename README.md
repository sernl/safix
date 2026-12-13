# safix

safix keeps secrets encrypted in git with [sops](https://github.com/getsops/sops) and [age](https://age-encryption.org), and works out from your declarations who can read each one.
You declare which person, machine or service holds a value; safix picks the encrypted file, writes the recipient policy in `.sops.yaml`, and delivers the value to a NixOS, nix-darwin or home-manager host, or to a process started with `safix run`.
Declarations are Nix modules, or a `safix.toml` file in a project with no Nix at all.

This page has two paths you can follow from start to finish: a NixOS host, and a project without Nix.
Each block on a path continues the one before it.

## A NixOS host, from one secret to a running service

This path takes a flake with a plain `nixosConfigurations` output, no flake-parts, from declaring one value to grafana reading it.
It follows a person called alice and a host called `web`.
Every nix block below is a region of [`examples/quickstart/`](examples/quickstart), a flake this repository evaluates, and the title names the file.

### Add the input

```nix title="examples/quickstart/flake.nix#inputs"
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";

    safix.url = "path:../..";
  };
```

Outside this repository the input is `safix.url = "github:sernl/safix";`.
home-manager is optional; this example also builds a home profile for alice, which [Your first secret](docs/tutorials/first-secret.md) explains.
The command-line tool is the flake's `packages.<system>.safix`, so `nix shell github:sernl/safix#safix` puts `safix` on your `PATH` with sops and age pinned beside it.

### Bind the declarations

```nix title="examples/quickstart/flake.nix#outputs"
  outputs =
    inputs@{ nixpkgs, home-manager, ... }:
    {
      # What the command reads: every verb evaluates an attribute of
      # `safix.lib`, so this output is what binds the declarations to the tree.
      safix.lib = inputs.safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        specialArgs = { inherit inputs; };
        modules = [ ./hosts/web.nix ];
      };

      homeConfigurations.alice = home-manager.lib.homeManagerConfiguration {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        extraSpecialArgs = { inherit inputs; };
        modules = [ ./home/alice.nix ];
      };
    };
```

`mkVault` evaluates the modules you give it together with safix's resolver and returns the result every `safix` command reads at the flake output `safix.lib`.
`specialArgs` is how `inputs` reaches the host module.

### Declare the value

```nix title="examples/quickstart/secrets.nix#declare"
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    recipientNote = "alice, example identity, decrypts nothing";

    # A value a person types. alice holds it, and the grant below hands the
    # same name to the machine, so the file is encrypted to alice and to web.
    private."grafana-admin-password" = {
      rotation = "quarterly";
      restartUnits = [ "grafana.service" ];
    };

    sharedWith.web."grafana-admin-password" = { };
  };

  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    recipientNote = "web, the age form of a host identity that does not exist";
    owner = "alice";
  };

  flake.safix.rotation.quarterly.every = "90d";
```

An entry names no file.
Its audience, here alice and `web`, decides which file it lands in, so moving a grant moves the value and nothing else.
`rotation = "quarterly"` gives the value a deadline ninety days after each write, which `safix check` reports once it passes.

### Replace the placeholder recipients

```console
$ safix keygen
```

Run as alice, this appends a new age identity to `~/.config/sops/age/keys.txt` and prints its public half, the recipient; the private half is not printed.
Paste the recipient into `flake.safix.users.alice.recipient`.
On the host, `ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub` prints the machine's recipient; paste it into `flake.safix.machines.web.recipient`.

### Write the policy and the value

```console
$ safix fix
$ git add .sops.yaml && git commit -m "safix: recipient policy"
$ safix set alice grafana-admin-password
```

`fix` writes `.sops.yaml` from the declarations and commits nothing; sops reads that file to decide whom a new file is encrypted to.
`set` prompts twice without echoing, encrypts the value into `secrets/safix/shared/alice,web/secrets.yaml`, and commits that file together with a timestamp record under `state/safix/definitions/alice/`.

### A second value nobody types

grafana also needs a secret key, which nobody has to know, so safix mints it.

```nix title="examples/quickstart/secrets.nix#generator"
  # A value nobody types: 32 random bytes in hexadecimal, minted by safix.
  # It carries no rotation policy, because grafana encrypts data with it and
  # offers no way to re-encrypt under a new key.
  flake.safix.users.alice.private."grafana-secret-key" = {
    generator.type = "hex";
    restartUnits = [ "grafana.service" ];
  };

  flake.safix.users.alice.sharedWith.web."grafana-secret-key" = { };
```

```console
$ safix generate alice
$ safix list alice
```

`generate` mints every declared value that has a generator and no value yet, and commits each.
`list` prints one row per name alice holds, with the file serving it and the time left before its rotation deadline.

### Point the host at the declarations

```nix title="examples/quickstart/hosts/web.nix#bind"
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.deriveHostKeys = true;
```

`safix.flake` reads the `safix.lib` output the flake already has, and `safix.machine` says which declared machine this host is.
`deriveHostKeys` decrypts with the host's own ed25519 SSH key, so the host needs no second key.

### Hand the values to grafana

```nix title="examples/quickstart/hosts/web.nix#service"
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

Activation decrypts each value with the host key and installs it at `config.safix.secrets.<name>.path`, here `/run/safix/grafana-admin-password`, owned by root with mode `0400`, in a store on ramfs or on tmpfs mounted without swap.
systemd copies each one into grafana's credential directory before starting the unit, which is where the `$__file{}` settings read it.
`restartUnits` restarts grafana when a value changes and not on every switch.

## A project without Nix

This path needs `safix`, `sops`, `age` and `git`, installed as [Installing without Nix](#installing-without-nix) describes, and a git repository holding a `.env` file that git ignores.

```console
$ safix init --from .env
$ safix import .env --delete-source
$ safix run --all -- printenv DATABASE_URL
```

`init` writes `safix.toml` with one entry per key of `.env`, names only, mints you an age identity if this machine has none, writes `.sops.yaml`, and commits both files.
`import` encrypts each value of `.env` into `secrets/safix/users/<you>/secrets.yaml`, commits once per entry, and then deletes `.env` after asking; it unlinks the file and does not overwrite it.
`run` starts the command with every entry in its environment under the variable it came from; `printenv` here prints one of them to show it arrived, so that value is now on your terminal too.
The values are plaintext in that process's environment for its lifetime, readable by the process, its children, other processes of the same user through `/proc/<pid>/environ`, and root.

A value that was never in a file is declared in `safix.toml` and set by hand:

```console
$ safix set session_secret
```

The entry `SESSION_SECRET = {}` is set under its lower-case name and reaches `run` as `SESSION_SECRET`.
[Your first secret without Nix](docs/tutorials/first-secret-without-nix.md) walks this path with the output of every command.

### Installing without Nix

Each release from 0.5.2 on attaches a prebuilt command for Linux on x86_64 and ARM64, as static executables, and for macOS on Apple silicon.
Download the archive for your platform and the release's `SHA256SUMS`, check both, and put the command on your `PATH`:

```console
$ version=0.5.2 target=x86_64-unknown-linux-musl
$ base=https://github.com/sernl/safix/releases/download/v$version
$ curl -fLO "$base/safix-$version-$target.tar.gz"
$ curl -fLO "$base/SHA256SUMS"
$ grep " safix-$version-$target.tar.gz\$" SHA256SUMS | sha256sum --check -
$ gh attestation verify "safix-$version-$target.tar.gz" --repo sernl/safix
$ tar -xzf "safix-$version-$target.tar.gz"
$ install -m 755 "safix-$version-$target/safix" ~/.local/bin/safix
```

The other targets are `aarch64-unknown-linux-musl` and `aarch64-apple-darwin`.
The checksum shows the archive is the one the release lists; the attestation shows a GitHub Actions workflow of this repository built it.
[Verifying a release download](docs/guides/verifying-a-release.md) says what each check proves, what the archive holds, and what Gatekeeper does with the macOS command, which Apple has not notarised.

Without a prebuilt archive for your platform, or to build a release yourself, use cargo with Rust 1.99 or later, from a release tag or from a checkout of this repository:

```console
$ cargo install --locked --git https://github.com/sernl/safix --tag v0.5.2 --bin safix safix
$ cargo install --locked --path crates/safix --bin safix
```

The first command builds release 0.5.2; the second builds the checkout you have.
`init`, `import`, `run`, `env` and `safix.toml` need 0.5.0 or later.
`--bin safix` installs the command alone, because the package also defines test helper binaries.

Either way the command is the bare command: it runs `sops`, `age`, `age-keygen` and `git` from your `PATH`.
Install them from their own releases at or above the versions this release is tested against: sops 3.13.3, age 1.3.2 and git 2.56.0.
GnuPG identities also need GnuPG 2.4.9 or later.
`SAFIX_SOPS` and `SAFIX_AGE` name a specific `sops` and `age` binary instead, and `safix check` notes when it used the one on `PATH`.

## What else exists

A home-manager profile imports `homeModules.safix` and receives the values its person holds, decrypted with that person's own identity.
The last step of [Your first secret](docs/tutorials/first-secret.md) adds one, and [Profile options](docs/reference/profile-options.md) lists its options.

A Mac managed by nix-darwin imports `darwinModules.safix`, which installs values and restarts launchd daemons.
The project's checks evaluate that module, and none activates a real Mac; [nix-darwin](docs/guides/nix-darwin.md) states what differs from NixOS.

A typed generator, `generator.type`, names one of fourteen kinds of value safix mints itself, from passwords to SSH and WireGuard keys.
Every type but `command` and `x509_identity` works without Nix; see [Generators](docs/guides/generators.md#typed-generators).

A rotation policy gives an entry a deadline, `safix rotate --due` mints new values for the generated entries past it and names `safix set` for the rest, and a home-manager timer can run it; see [Rotating secrets](docs/guides/rotating-secrets.md).

A group is a set of people, machines and services an entry is shared with as one audience, and a machine decrypts with its own host identity; see [Custody](docs/concepts/custody.md) and [Unattended hosts](docs/guides/unattended-hosts.md).

`--json` on `check`, `list`, `audit`, `sync` and `rotate --due --dry-run` prints documents whose schemas `safix schema` prints; see [JSON output](docs/reference/json-output.md).

`safix completions bash`, `zsh`, `fish` or `nushell` prints a shell completion script; see [Tooling commands](docs/reference/cli/tooling.md#completions).

Every command that reveals a value records it first in an access log, `$XDG_STATE_HOME/safix/access.jsonl`, which `safix log` reads, and a coding-agent session has to give `--reason`; see [The access log](docs/concepts/access-log.md).

`safix provider` serves secretspec's reads from a safix repository through `safix://` addresses and refuses its writes, which go through `safix set`, `import` or `generate` instead; see [secretspec](docs/guides/secretspec.md).

`safix sync` moves values between safix and clan, KeePassXC, pass, Bitwarden or 1Password, one declared mapping at a time, and `safix audit` reports where the two sides differ; see [Syncing to password managers](docs/guides/syncing-password-managers.md).

`safix migrate` converts sops-nix and agenix files and verifies every value before publishing it; see [Migrating from sops-nix and agenix](docs/guides/migrating-from-sops-nix-and-agenix.md).

In a flake-parts flake, `flakeModules.default` takes the place of `mkVault`; see [flake-parts](docs/guides/flake-parts.md).

[Using safix in CI](docs/guides/ci.md) gives a runner without Nix its own identity and hands one scope of entries to a GitHub Actions job.

## What is protected

A value is encrypted in git to the recipients of its audience, and someone who holds none of those identities learns no value from the repository.
They do learn the entry names, which file each audience has, every recipient public key and the commit history.

Outside the repository, safix puts plaintext in these places: the installed store on a host, `/run/safix` on NixOS and a per-user runtime directory for home-manager; the environment of a process started by `safix run`, for its lifetime; the standard output of `safix env` and `safix get` and the terminal of `safix view`; and a staging directory on ramfs or tmpfs while `edit`, a generator or a file delivered by `run` works.
A copy made after that, such as the one systemd's `LoadCredential` makes above, and whatever a program does with a value, are outside what safix controls.
Anyone who holds an identity in an audience, anything running as that person on a machine holding it, and root on that machine can read the value.
Removing someone from an audience is not revocation: they have already read the value, and only a new value takes it back.
The access log records reveals made through safix; it does not stop a holder decrypting the file with sops directly.
[Threat model](docs/concepts/threat-model.md) states each surface in full.

## Documentation

[The documentation index](docs/index.md) lists every tutorial, guide, concept page and reference page.
[`examples/README.md`](examples/README.md) describes the example trees this repository evaluates, and [`CONTRIBUTING.md`](CONTRIBUTING.md) how to work on the repository.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
