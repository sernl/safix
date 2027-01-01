# release-distribution Specification

## Purpose

How a release reaches someone without Nix: the standalone command the flake builds for each platform a release ships, the archive that carries it with what it needs to be installed, the tag that publishes the archives only for a release of main, the build that proves them before a tag exists, and the authority each job of the release workflow holds.

## Requirements

### Requirement: The standalone command needs nothing from a Nix store

The flake SHALL build, for each platform a release ships, the command without the Nix wrapper.
On linux it SHALL be a static executable; on darwin it SHALL load only libraries the system ships.
On every platform it SHALL name no store path, and it SHALL report the workspace version.

#### Scenario: The linux command is static

- **WHEN** the linux standalone command's program headers and dynamic section are read
- **THEN** it requests no program interpreter and names no shared library

#### Scenario: The darwin command loads only system libraries

- **WHEN** the darwin standalone command's load commands are read
- **THEN** every library it loads is under `/usr/lib` or `/System/Library`, and no run path points into the store

#### Scenario: No store path survives into the command

- **WHEN** the bytes of the command are searched for a store path, a hash-named entry under the store directory
- **THEN** none is found, including in the source locations compiled into dependency code

#### Scenario: The command reports its version

- **WHEN** the command is run with `--version`
- **THEN** it prints `safix <version>`, where `<version>` is the workspace version in `Cargo.toml`

### Requirement: A release archive holds the command and what it needs to be installed

The flake SHALL build one archive per platform named `safix-<version>-<target>.tar.gz`, where `<target>` is the Rust target triple.
It SHALL unpack to one directory holding the command, both licence texts, an install note and, where the build can run the command, the four completion scripts it prints.

#### Scenario: The archive's members are present

- **WHEN** an archive is unpacked
- **THEN** `safix-<version>-<target>/` holds `safix`, `INSTALL`, `LICENSE-MIT`, `LICENSE-APACHE` and `completions/` with the bash, zsh, fish and nushell scripts

#### Scenario: The archive records no build-machine detail

- **WHEN** an archive is listed
- **THEN** every member has owner and group 0 and the same fixed timestamp, and the members are in name order

### Requirement: A release tag publishes the archives only for a release of main

On a pushed `v*` tag the release workflow SHALL attach every platform's archive, `REPRODUCIBILITY`, a `SHA256SUMS` file over them and a build provenance attestation for each to the tag's release.
It SHALL refuse to publish when the tag's version differs from `Cargo.toml`'s or the tagged commit is not on `main`.

#### Scenario: A tag that does not name the workspace version is refused

- **WHEN** a tag `v<x>` is pushed and `Cargo.toml` declares a version other than `<x>`
- **THEN** the workflow fails before publishing and names both versions

#### Scenario: A tag on a commit outside main is refused

- **WHEN** a tag is pushed on a commit that is not an ancestor of `main`
- **THEN** the workflow fails before publishing and names the commit

#### Scenario: Publishing does not depend on who created the release

- **WHEN** the release for the tag already exists, created by hand before or during the run
- **THEN** the workflow uploads to it, replacing any asset of the same name, and otherwise creates it
- **AND** the release ends with the three archives, `REPRODUCIBILITY` and `SHA256SUMS` either way

#### Scenario: A user verifies where an archive came from

- **WHEN** a user runs `gh attestation verify <archive> --repo sernl/safix` on a published archive
- **THEN** it verifies an attestation signed for that archive's digest by the release workflow of `sernl/safix`

### Requirement: The release build is proven before a tag exists

Every push and pull request that changes what the archives are built from SHALL build the same archives on the same runners, run the same assertions and keep the archives as workflow artefacts, without publishing anything.

#### Scenario: A pull request builds and publishes nothing

- **WHEN** a pull request changes the crates, the flake or the release workflow
- **THEN** the workflow builds every archive and checks it, and no job with write permission runs

### Requirement: The release workflow holds no more authority than each job needs

Every action SHALL be pinned by full commit SHA.
The workflow's default permissions SHALL be empty, the publishing job SHALL be the only one with write permission or an identity token, and it SHALL run no code from the repository.
No job SHALL write to a shared cache.

#### Scenario: A fork's pull request cannot publish or poison a cache

- **WHEN** the workflow runs for a pull request from a fork
- **THEN** its jobs hold read permission only, no cache credential, and the publishing job does not run

### Requirement: Every archive is built twice and published only when both builds agree

The release workflow SHALL build each target's archive in two jobs on hosted runners of different images.
Each job SHALL compile the dependencies, the command and the archive itself, and no job SHALL substitute or write a cache this repository's outputs could be in.
A target whose two builds differ SHALL fail the run and SHALL NOT be published.

#### Scenario: Two equal builds are recorded as reproduced

- **WHEN** both builds of a target produce an archive with the same SHA-256
- **THEN** the job summary and `REPRODUCIBILITY` record `REPRODUCED`, the target, and each build's runner label, image and digest

#### Scenario: Two different builds fail the run and keep both archives

- **WHEN** the two builds of a target produce archives with different SHA-256 digests
- **THEN** the run fails, the target is recorded as `DIFFERS`, and both archives are uploaded as the `mismatch` artefact
- **AND** on a tag nothing is published

#### Scenario: A substituted build does not count

- **WHEN** a build job's store records the dependency build, the command or the archive as not built on that runner
- **THEN** the job fails naming the path

### Requirement: A release carries the record of the comparison

A release SHALL attach `REPRODUCIBILITY` beside the archives, list it in `SHA256SUMS`, and cover it with the build provenance attestation.
The publishing job SHALL refuse a record that does not mark every target `REPRODUCED`.

#### Scenario: A user reads the record

- **WHEN** a user downloads `REPRODUCIBILITY` and `SHA256SUMS` from a release
- **THEN** `sha256sum --check` accepts the record, and it has one `REPRODUCED` line per target whose digests equal that target's archive in `SHA256SUMS`

### Requirement: Linux packages install only files

Each Linux release SHALL include a Debian package and an RPM for each archive, with its exact binary in `/usr/bin`, four completions, both licences and a manual generated from help.
Each package SHALL be compared across both builders, listed in `SHA256SUMS` and attested like its archive.

#### Scenario: Upgrade and remove a package

- **WHEN** a user upgrades from an older package
- **THEN** the package manager replaces the files without configuring a service
- **AND** explicit host setup accepts the installed command and the package manager can remove it after host removal

#### Scenario: A package differs

- **WHEN** the two RPMs differ even though the archives agree
- **THEN** publication fails and both RPMs remain for comparison

### Requirement: Package definitions use checked sources

The Homebrew formula SHALL install the matching release archive with completions and dependencies on Apple silicon and both Linux architectures.
Its update script SHALL verify the provenance of the checksums and check the formula against the newest stable release with archives.
A standalone nixpkgs expression SHALL build against the pinned nixpkgs.

#### Scenario: The tap is stale

- **WHEN** a newer release with archives is published
- **THEN** checking the tap fails until regenerated from verified checksums, without blocking the release tag

### Requirement: Notarisation preserves the reference archive

On release tags the workflow SHALL sign a copy of the Mac command and submit a separate ZIP to Apple when credentials exist, without changing the original archive.

#### Scenario: Credentials are absent

- **WHEN** the signing credentials are absent
- **THEN** the job reports the skip and the original archive is still published

#### Scenario: Apple rejects a submission

- **WHEN** Apple rejects the signed ZIP
- **THEN** publication fails instead of distributing an unverified ZIP
