---
title: "Verifying a release download"
---

## What you will have

Check a release download before installing it.
A checksum detects damage, an attestation identifies the workflow and tag, and the reproducibility record compares two builds.

Release 0.5.2 is the first release with prebuilt archives.
Earlier releases are installed with `cargo install`, as [Installing without Nix](../../README.md#installing-without-nix) describes.

## What a release carries

Each release from 0.5.2 on carries one archive per platform, a checksums file, and a provenance attestation for each.
Each release from 0.6.0 on also carries `REPRODUCIBILITY`, the record of two builds of every archive compared.

| Platform | Archive |
| --- | --- |
| Linux on x86_64 | `safix-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux on ARM64 | `safix-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS on Apple silicon | `safix-<version>-aarch64-apple-darwin.tar.gz` |

There is no archive for macOS on Intel, because the Nix release safix builds with no longer supports that platform.
From 0.10.0, [Linux packages](install-linux-packages.md) contain the same executable and completions as the corresponding archive, both licence files and `man safix` generated from the command’s help.
Look for `safix_<version>-1_amd64.deb` or `safix_<version>-1_arm64.deb`, and `safix-<version>-1.x86_64.rpm` or `safix-<version>-1.aarch64.rpm`.
The [Homebrew formula](install-homebrew.md) uses the archives.

When Apple accepts the signed command, `safix-<version>-aarch64-apple-darwin-notarised.zip` contains that command alone.
Signing changes the executable and adds a timestamp, so the original archive stays separate for reproducible builds.

Each archive unpacks to one directory, `safix-<version>-<target>/`, holding:

- `safix`, the command;
- `INSTALL`, a short note on installing it and what else it needs;
- `LICENSE-MIT` and `LICENSE-APACHE`;
- `completions/`, the bash, zsh, fish and nushell scripts that `safix completions <shell>` prints.

The Linux command is a static executable linked against musl: it needs no loader and no shared library from the host.
The macOS command loads only libraries the system ships under `/usr/lib` and `/System/Library`.
Neither loads anything from a Nix store, and neither names a store path.

`SHA256SUMS` lists each archive, package and optional ZIP in the release, and `REPRODUCIBILITY` where the release carries one.
To verify a package or ZIP use its exact filename instead of the archive name in both commands below.

The release publishes no software bill of materials.

## Check the checksum

Download the archive for your platform and `SHA256SUMS` from the same release:

```console
$ version=0.10.0 target=x86_64-unknown-linux-musl
$ base=https://github.com/sernl/safix/releases/download/v$version
$ curl -fLO "$base/safix-$version-$target.tar.gz"
$ curl -fLO "$base/SHA256SUMS"
$ grep " safix-$version-$target.tar.gz\$" SHA256SUMS | sha256sum --check -
safix-0.10.0-x86_64-unknown-linux-musl.tar.gz: OK
```

On macOS, `shasum -a 256 --check -` takes the place of `sha256sum --check -`.

A match tells you the archive arrived intact and is the one the release lists.
It does not tell you who built it: anyone who can change the release can change both files together.

## Check the attestation

The release workflow signs a build provenance attestation for every download, including `SHA256SUMS` and `REPRODUCIBILITY` where present.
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

## Read the reproducibility record

From 0.6.0 on, the release workflow builds every archive twice and publishes nothing unless the two builds of each target have the same SHA-256.
The two builds run as separate jobs on GitHub-hosted runners of different images:

| Platform | First runner | Second runner |
| --- | --- | --- |
| Linux on x86_64 | `ubuntu-latest` | `ubuntu-24.04` |
| Linux on ARM64 | `ubuntu-24.04-arm` | `ubuntu-22.04-arm` |
| macOS on Apple silicon | `macos-26` | `macos-15` |

`REPRODUCIBILITY` has one line per archive and, from 0.10.0, one per package with `.deb` or `.rpm` appended to the target.
There is no comparison line for the signed ZIP.
Each line holds the verdict, the target, and then the runner label, image name and version, and SHA-256 of each build, separated by tabs:

```console
$ curl -fLO "$base/REPRODUCIBILITY"
$ grep " REPRODUCIBILITY\$" SHA256SUMS | sha256sum --check -
REPRODUCIBILITY: OK
$ grep -v '^#' REPRODUCIBILITY | cut -f 1,2
REPRODUCED	x86_64-unknown-linux-musl
REPRODUCED	aarch64-unknown-linux-musl
REPRODUCED	aarch64-apple-darwin
```

A published release only ever records `REPRODUCED`, because a run whose two builds of any target differ fails before it publishes.
Each line's digests match the corresponding file in `SHA256SUMS`.
`gh attestation verify REPRODUCIBILITY --repo sernl/safix` checks the file's provenance like an archive's.

Each job compiles safix and its dependencies itself.
The only binary cache either job reads is cache.nixos.org, which supplies the Rust toolchain, the linker, musl and the macOS SDK, and holds nothing this repository builds.
No job writes to any cache.
Each job fails unless its Nix store records that it built the dependency build, the command and the archive itself rather than downloading them.

The agreement shows that the build does not depend on the runner image or the machine it ran on, as far as two images can show.
It does not show that someone outside GitHub would get the same bytes.
Both builds run the same workflow from the same commit, with the same toolchain binaries from cache.nixos.org, on GitHub's machines.
A fault or compromise in any of those reaches both builds alike, which an independent rebuild by another party would expose and this comparison cannot.

On Linux the build runs inside Nix's sandbox, which shows it nothing of the runner image beyond the kernel.
On macOS the build reads more of the runner.
Nix's macOS build environment takes `/bin/sh`, `/usr/lib/libSystem.B.dylib` and `/usr/lib/system/libunc.dylib` from the host, and the check workflow records that GitHub's macOS runners build without Nix's sandbox.
The SDK the command links against is not the runner's Xcode: it is nixpkgs' `apple-sdk` 14.4, unpacked from Apple's Command Line Tools package and pinned by its hash.
On macOS the two builds therefore also show that two macOS versions' host tools gave the same bytes.

## Install the command

```console
$ tar -xzf "safix-$version-$target.tar.gz"
$ install -m 755 "safix-$version-$target/safix" ~/.local/bin/safix
$ safix --version
safix 0.10.0
```

Any directory on your `PATH` works in place of `~/.local/bin`.

The archive's command is the bare command, without the wrapper the Nix package adds.
It runs `sops`, `age`, `age-keygen` and `git` from your `PATH`, or the `sops` and `age` that `SAFIX_SOPS` and `SAFIX_AGE` name.
[Installing without Nix](../../README.md#installing-without-nix) gives the tool versions each release is tested against.

## What the archives are not

The archives are not shown to be reproducible by an independent party on every platform.
They are built by Nix from the pinned `flake.lock`, with sorted names, fixed timestamps and no recorded owner.
From 0.6.0 on, every release's two builds of each target agreed, as [Read the reproducibility record](#read-the-reproducibility-record) describes, on GitHub's machines only.
For x86_64 Linux, two comparisons outside GitHub have been made.
On a development commit before any release carried archives, the archive a GitHub runner built had the same SHA-256 as one built for the same commit on another Linux machine.
That machine compiled safix and its dependencies itself, with the same toolchain from cache.nixos.org.
For the published 0.5.2 release, the downloaded `safix-0.5.2-x86_64-unknown-linux-musl.tar.gz` had the same SHA-256 as a build of `safix-release-archive` at the `v0.5.2` tag on that other machine.
No comparison outside GitHub has been made for ARM64 Linux or macOS.
To compare a release yourself, run `nix build .#safix-release-archive` at the release tag on a machine of the same platform, and compare the result with `sha256sum`.

The command in the Mac `.tar.gz` is not signed with an Apple Developer ID or notarised by Apple.
For a notarised download, verify the ZIP as above, unpack it with `ditto -x -k "$file" ./signed`, then check `codesign --verify --strict ./signed/safix` and `spctl --assess --type execute --verbose ./signed/safix` online.
If no ZIP is listed, that release offers only the original archive for macOS.

Apple documents two Gatekeeper behaviours that bear on it ([Gatekeeper and runtime protection in macOS](https://support.apple.com/guide/security/sec5599b66df/web)).
Software is checked for known malicious content the first time it is opened, however it arrived.
Software that was downloaded needs the user's approval before it is first opened.
For software that is not notarised, Apple's documented way to give that approval is in System Settings: after the first attempt to run it, open Privacy & Security and choose Open Anyway ([Safely open apps on your Mac](https://support.apple.com/102445)).

Apple documents the mark that records a download as something the downloading app opts into ([`LSFileQuarantineEnabled`](https://developer.apple.com/documentation/bundleresources/information-property-list/lsfilequarantineenabled)).
Apple's documentation does not say which browsers set it, or whether a file fetched with `curl` in Terminal carries it.
This project has not observed either case on a Mac, so it states neither as fact.
`xattr -l safix` lists `com.apple.quarantine` on a file macOS has marked as downloaded.
