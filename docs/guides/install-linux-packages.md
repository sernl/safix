---
title: "Install on Debian, Ubuntu or Fedora"
---

Use the package for your machine from the [release downloads](https://github.com/sernl/safix/releases) starting with 0.10.0.
Install the GitHub CLI (`gh`) for verification first.

## Debian 13 and Ubuntu 24.04 or 26.04

Enable Universe on Ubuntu for `age`.

```sh
version=0.10.1
file=safix_${version}-1_$(dpkg --print-architecture).deb
gh release download "v$version" --repo sernl/safix --pattern "$file"
gh attestation verify "$file" --repo sernl/safix --signer-workflow sernl/safix/.github/workflows/release.yml --source-ref "refs/tags/v$version" &&
  sudo apt install "./$file"
```

APT installs `age`, `git`, `bubblewrap` and `openssh-client`.
[Debian 13](https://packages.debian.org/trixie/age) and [Ubuntu 26.04](https://packages.ubuntu.com/resolute/age) ship age 1.2.1, and [Ubuntu 24.04](https://packages.ubuntu.com/noble/age) ships 1.1.1.
For hybrid recipients install both `age` and `age-keygen` from a verified [age release](https://github.com/FiloSottile/age/releases) at least 1.3 in `/usr/local/bin` before host setup.
Check `command -v age age-keygen` and `age --version` under the account that will run setup.
With the distribution version, use `safix init --classic` to create a classic identity.

## Fedora 45

```sh
version=0.10.1
file=safix-$version-1.$(uname -m).rpm
gh release download "v$version" --repo sernl/safix --pattern "$file"
gh attestation verify "$file" --repo sernl/safix --signer-workflow sernl/safix/.github/workflows/release.yml --source-ref "refs/tags/v$version" &&
  sudo dnf install "./$file"
```

DNF installs [age](https://packages.fedoraproject.org/pkgs/age/age/) (1.3 or newer with updates), `git-core`, `bubblewrap` and `openssh-clients`.
Keep SELinux enforcing and follow the [server guide](servers-without-nix.md) for the service’s file labels.

## SOPS and first use

None of these distributions supplies `sops` in its standard repositories.
For SOPS files, follow the [SOPS release verification instructions](https://github.com/getsops/sops/releases/tag/v3.13.3) for the download matching your architecture.
On Debian or Ubuntu install it with `sudo apt install "./sops_3.13.3_$(dpkg --print-architecture).deb"`.
On Fedora use `sudo install -o root -g root -m 755 sops-v3.13.3.linux.amd64 /usr/local/bin/sops`, replacing `amd64` with `arm64` on ARM.
Raw age files do not need SOPS.

Check `safix --version` and `man safix`, then [write your first secret](../tutorials/first-secret-without-nix.md) or [set up a service](servers-without-nix.md).
The package owns `/usr/bin/safix` and installs no service.
Remove any earlier manual copy that shadows it on `PATH`.
To upgrade, repeat the download and verification for the new version, then run the same APT command or `sudo dnf upgrade "./$file"`.
To uninstall, first undo any [host setup](servers-without-nix.md) with `sudo /usr/bin/safix host remove`, then run `sudo apt remove safix` or `sudo dnf remove safix`.
Host removal keeps a generated identity; keep its backup safe.
