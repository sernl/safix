# Proposal

## Why

Installing safix without Nix means compiling it with `cargo install`, which needs a Rust 1.99 toolchain and several minutes on the machine that installs it.
A release carries no executable, so a CI runner or a workstation without Rust has no way to run safix that does not start with a toolchain.
The command needs nothing at runtime that a static build cannot carry: it drives sops, age and git as subprocesses and links none of them.

## What Changes

- The flake builds a standalone command per platform: a static musl executable on x86_64-linux and aarch64-linux, and on aarch64-darwin an executable that loads only system libraries.
  It is the bare command, without the wrapper `packages.safix` adds, and it names no store path.
- The flake builds a release archive per platform, `safix-<version>-<target>.tar.gz`, holding the command, both licences, an install note and the four completion scripts.
- Flake checks assert the archive's contents, the command's version and the absence of store paths on every platform; static linkage on linux; and system-only libraries on darwin.
- A new workflow, `.github/workflows/release.yml`, builds the archives on every push and pull request that touches their inputs, without publishing.
  On a `v*` tag it refuses a tag whose version differs from `Cargo.toml`'s or whose commit is not on `main`, then attaches the archives, a `SHA256SUMS` file and a build provenance attestation to the release, creating the release if it is absent.
- The README's install section leads with the prebuilt archive; a new guide says how to verify a download and what the archives are not.
- `CONTRIBUTING.md` records how a release is cut.

## Capabilities

### New Capabilities

- `release-distribution`: what a release attaches for a machine without Nix, how it is built and checked, and what a user can verify about it.

### Modified Capabilities

None.

## Impact

- New: `modules/flake/release/default.nix`, `modules/flake/release/install.txt`, `.github/workflows/release.yml`, `docs/guides/verifying-a-release.md`.
- Changed: `flake.nix` (one import line), `README.md` (the install section), `CONTRIBUTING.md` (a release section), `docs/index.md` and `docs/guides/ci.md` (the sentence saying no binaries are published).
- No change to the command's behaviour, and none to `packages.safix`: the standalone command is a second build of the same source.
- 0.5.2 is the first release with archives: the flake at `v0.5.1` defines no release archive, so the workflow cannot build one for that tag.
