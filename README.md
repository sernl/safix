# safix

safix helps people who keep application and service secrets in Git on Linux and macOS.
Declare who may read each value in `safix.toml` or a Nix flake.
safix encrypts it with [sops](https://github.com/getsops/sops) or [age](https://age-encryption.org) and gives it to the command, account or service that needs it.

**[Store and share your first secret](docs/tutorials/start.md)** with a colleague, from an empty directory to a committed, encrypted token.
Once both people are declared, add the token and type it twice at the hidden prompts:

```sh title="examples/without-nix/first-steps.sh#store"
safix add alice API_TOKEN --share-with bob
```

Give just that token to one program:

```sh title="examples/without-nix/first-steps.sh#use"
safix run --only api_token alice -- sh -c 'test -n "$API_TOKEN" && echo ready'
```

## Platforms

| Where do you need the value? | Start here |
| --- | --- |
| Debian, Ubuntu, Fedora, Arch or Alpine without Nix | [Install for a service or one user](docs/guides/servers-without-nix.md) |
| A Mac without Nix | [Install at boot or login](docs/guides/macs-without-nix.md) |
| NixOS | [Give Grafana a password](docs/tutorials/first-secret.md) using a [plain flake](examples/nixos) or [flake-parts](docs/guides/flake-parts.md) |
| A project or CI job | [Import a dotenv file](docs/guides/onboarding-an-existing-project.md) or [run in CI](docs/guides/ci.md) |
| Other Nix configurations | [System Manager](docs/guides/system-manager.md), [nix-darwin](docs/guides/nix-darwin.md), [home-manager](examples/home-manager) or [Finix](docs/reference/profile-options.md#finix) |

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
$ version=0.10.1 target=x86_64-unknown-linux-musl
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
$ cargo install --locked --git https://github.com/sernl/safix --tag v0.10.1 --bin safix safix
```

The standalone command runs `sops`, `age`, `age-keygen` and `git` from your `PATH`.
It is tested against sops 3.13.3, git 2.56.0, and age 1.3.2 and 1.4.0; GnuPG identities need GnuPG 2.4.9 or later.

### Installing with Nix

The flake's `safix` package includes the versions of sops and age it is tested against:

```console
$ nix profile install github:sernl/safix/v0.10.1#safix
```

## What is protected

Git holds encrypted values, but reveals names, paths, recipients and history.
Anyone with a matching private key can decrypt the files, including old revisions.
[Replace the value after removing access](docs/guides/after-removing-access.md).
A program that receives plaintext, its children and an administrator on the host can read or copy it.
Review the project before running its code and protect the keys separately.
[Threat model](docs/concepts/threat-model.md) states each surface in full.
[`SECURITY.md`](SECURITY.md) says how to report a problem privately.

[Documentation](docs/index.md) · [Examples](examples/README.md) · [Contributing](CONTRIBUTING.md)

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
