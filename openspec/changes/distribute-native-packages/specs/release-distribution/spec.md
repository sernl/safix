## ADDED Requirements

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
