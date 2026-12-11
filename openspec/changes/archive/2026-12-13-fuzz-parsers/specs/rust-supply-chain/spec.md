## MODIFIED Requirements

### Requirement: The stated minimum toolchain version is the one that is built

The workspace SHALL declare a minimum supported rust version equal to the toolchain the flake pins, and that declaration SHALL be enforced by the build tool rather than by documentation.

#### Scenario: The number and its enforcement

- **WHEN** the workspace manifest is read
- **THEN** it declares the minimum version
- **AND** a build on an older toolchain fails naming the required version, without any check of this repository's having to run

#### Scenario: The rule that produced the number

- **WHEN** the choice of version is documented
- **THEN** it records that the repository states the newest version it requires rather than the oldest it might tolerate
- **AND** the reason given is that only one toolchain is ever compiled against, so a lower number would be an untested compatibility claim

#### Scenario: Lowering it later

- **WHEN** a lower minimum is wanted
- **THEN** the field is lowered together with a check that builds the workspace on that older toolchain
- **AND** the stated number does not move ahead of the check

#### Scenario: The fuzzing shell uses the same compiler with no unstable flags

- **WHEN** the on-demand fuzzer is built
- **THEN** it is compiled by the pinned compiler the checks use, with no unstable flag and no `RUSTC_BOOTSTRAP` in the fuzzing development shell, the fuzzing application, any check or the package build
- **AND** an unstable feature used in any crate therefore fails the fuzzer's build as it fails the build and lint checks

### Requirement: Library code may not panic by construction

Clippy SHALL run with the pedantic group enabled and with the panicking constructions denied in the library crate, and the exceptions SHALL be enumerated in the workspace manifest rather than scattered as attributes.

#### Scenario: What is denied

- **WHEN** the lint configuration is read
- **THEN** unwrapping, expecting, explicit panicking, slice indexing, and the lossy arithmetic and conversion lints are denied for library code
- **AND** each relaxation of the pedantic group is listed in one place

#### Scenario: Why these lints and not hygiene in general

- **WHEN** the reason for the denial is recorded
- **THEN** it states that a panic in a runtime holding a decrypted value unwinds through the drop that zeroes it, and that a panic message is a place a value could surface if a type ever grew a rendering trait
- **AND** it states that every failure being a returned result is what makes the refusal model true for an embedder and not only for the command

#### Scenario: The command's one exception

- **WHEN** the command crate uses a panicking construction
- **THEN** it is in the program's entry point only
- **AND** the alternative there would be unreachable code

#### Scenario: The fuzz crate carries the same lint set

- **WHEN** the fuzz crate, which sits outside the workspace with its own lock file, is linted
- **THEN** its lint table is identical to the workspace's, unsafe code is forbidden in it, and clippy runs over it with warnings denied
- **AND** a difference between the two lint tables fails a check

### Requirement: Dependencies are reviewed for licence, provenance and duplication

A dependency check SHALL run offline over the locked graph and SHALL fail on a licence outside the allowed set, a source outside the allowed registries, or a duplicated dependency version.

#### Scenario: What the offline check covers

- **WHEN** the dependency check runs
- **THEN** it evaluates bans, licences and sources
- **AND** it does so without network access, over the locked graph

#### Scenario: The allowed licences are enumerated

- **WHEN** the configuration is read
- **THEN** the permitted licences are listed explicitly
- **AND** the repository's own dual licence is among them

#### Scenario: The fuzz crate's graph is reviewed separately under the same rules

- **WHEN** the fuzz crate's lock file is checked
- **THEN** the same configuration's bans, licences and sources are evaluated over it, and the pinned advisory database is scanned against it, each as a check of its own
- **AND** the fuzzing engine and its dependencies appear in neither the shipped lock file nor the shipped graph's review
