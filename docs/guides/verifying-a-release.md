---
title: "Verifying a release download"
---

## What you will have

This page shows you how to check a prebuilt `safix` archive before you run it.
At the end you know the archive is the one the release lists, that a workflow of `sernl/safix` built it from a tagged commit, and what neither check tells you.

Release 0.5.2 is the first release with prebuilt archives.
Earlier releases are installed with `cargo install`, as [Installing without Nix](../../README.md#installing-without-nix) describes.

## What a release carries

Each release from 0.5.2 on carries one archive per platform, a checksums file, and a provenance attestation for each.

| Platform | Archive |
| --- | --- |
| Linux on x86_64 | `safix-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux on ARM64 | `safix-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS on Apple silicon | `safix-<version>-aarch64-apple-darwin.tar.gz` |

There is no archive for macOS on Intel, because the Nix release safix builds with no longer supports that platform.

Each archive unpacks to one directory, `safix-<version>-<target>/`, holding:

- `safix`, the command;
- `INSTALL`, a short note on installing it and what else it needs;
- `LICENSE-MIT` and `LICENSE-APACHE`;
- `completions/`, the bash, zsh, fish and nushell scripts that `safix completions <shell>` prints.

The Linux command is a static executable linked against musl: it needs no loader and no shared library from the host.
The macOS command loads only libraries the system ships under `/usr/lib` and `/System/Library`.
Neither loads anything from a Nix store, and neither names a store path.

`SHA256SUMS` lists the SHA-256 digest of every archive in the release.

The release publishes no software bill of materials.

## Check the checksum

Download the archive for your platform and `SHA256SUMS` from the same release:

```console
$ version=0.5.3 target=x86_64-unknown-linux-musl
$ base=https://github.com/sernl/safix/releases/download/v$version
$ curl -fLO "$base/safix-$version-$target.tar.gz"
$ curl -fLO "$base/SHA256SUMS"
$ grep " safix-$version-$target.tar.gz\$" SHA256SUMS | sha256sum --check -
safix-0.5.3-x86_64-unknown-linux-musl.tar.gz: OK
```

On macOS, `shasum -a 256 --check -` takes the place of `sha256sum --check -`.

A match tells you the archive arrived intact and is the one the release lists.
It does not tell you who built it: anyone who can change the release can change both files together.

## Check the attestation

The release workflow signs a build provenance attestation for every archive and for `SHA256SUMS`.
The attestation is signed with a short-lived Sigstore certificate issued to the workflow run, and GitHub stores it with the repository.
The GitHub CLI verifies it:

```console
$ gh attestation verify "safix-$version-$target.tar.gz" \
    --repo sernl/safix \
    --signer-workflow sernl/safix/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version"
```

A passing verification tells you that a run of `.github/workflows/release.yml` in `sernl/safix`, on a GitHub-hosted runner, built a file with exactly this digest from the commit the tag `v<version>` names.
`--signer-workflow` refuses an attestation signed by any other workflow of the repository, and `--source-ref` refuses one made for any other ref.

Before the workflow builds or publishes anything for a tag, it refuses the tag if its version differs from the one `Cargo.toml` declares, or if the tagged commit is not on `main`.

The attestation does not tell you the source is free of defects.
It tells you which source and which workflow produced the file, so that you can read both.

## Install the command

```console
$ tar -xzf "safix-$version-$target.tar.gz"
$ install -m 755 "safix-$version-$target/safix" ~/.local/bin/safix
$ safix --version
safix 0.5.3
```

Any directory on your `PATH` works in place of `~/.local/bin`.

The archive's command is the bare command, without the wrapper the Nix package adds.
It runs `sops`, `age`, `age-keygen` and `git` from your `PATH`, or the `sops` and `age` that `SAFIX_SOPS` and `SAFIX_AGE` name.
[Installing without Nix](../../README.md#installing-without-nix) gives the tool versions each release is tested against.

## What the archives are not

The archives are not shown to be reproducible bit for bit on every platform.
They are built by Nix from the pinned `flake.lock`, with sorted names, fixed timestamps and no recorded owner.
For x86_64 Linux, two comparisons have been made.
On a development commit before any release carried archives, the archive a GitHub runner built had the same SHA-256 as one built for the same commit on another Linux machine, which compiled safix and its dependencies itself with the same toolchain from cache.nixos.org.
For the published 0.5.2 release, the downloaded `safix-0.5.2-x86_64-unknown-linux-musl.tar.gz` had the same SHA-256 as a build of `safix-release-archive` at the `v0.5.2` tag on that other machine.
No comparison has been made for ARM64 Linux or macOS.
To compare a release yourself, run `nix build .#safix-release-archive` at the release tag on a machine of the same platform, and compare the result with `sha256sum`.

The macOS command is not signed with an Apple Developer ID and not notarised by Apple.
Apple documents two Gatekeeper behaviours that bear on it ([Gatekeeper and runtime protection in macOS](https://support.apple.com/guide/security/sec5599b66df/web)).
Software is checked for known malicious content the first time it is opened, however it arrived.
Software that was downloaded needs the user's approval before it is first opened.
For software that is not notarised, Apple's documented way to give that approval is in System Settings: after the first attempt to run it, open Privacy & Security and choose Open Anyway ([Safely open apps on your Mac](https://support.apple.com/102445)).

Apple documents the mark that records a download as something the downloading app opts into ([`LSFileQuarantineEnabled`](https://developer.apple.com/documentation/bundleresources/information-property-list/lsfilequarantineenabled)).
Apple's documentation does not say which browsers set it, or whether a file fetched with `curl` in Terminal carries it.
This project has not observed either case on a Mac, so it states neither as fact.
`xattr -l safix` lists `com.apple.quarantine` on a file macOS has marked as downloaded.
