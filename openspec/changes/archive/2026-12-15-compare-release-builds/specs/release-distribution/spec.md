## ADDED Requirements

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

## MODIFIED Requirements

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
