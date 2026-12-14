# Proposal

## Why

Only the x86_64 Linux archive has ever been compared with a second, independent build, and that comparison was made by hand.
The ARM64 Linux and macOS archives carry a provenance attestation and no evidence that building them again gives the same bytes, and nothing compares any archive automatically.

## What Changes

- The release workflow builds every target twice, in two jobs on GitHub-hosted runners of different images: `ubuntu-latest` and `ubuntu-24.04`, `ubuntu-24.04-arm` and `ubuntu-22.04-arm`, `macos-26` and `macos-15`.
- Neither build can be handed the other's output: the project's cachix cache is no longer a substituter of the release workflow, no job writes any cache, and each build job fails unless its store records that it built the dependency build, the command and the archive itself.
- A new job compares the two SHA-256 digests of each target, writes a `REPRODUCED` or `DIFFERS` line per target to the job summary and to `REPRODUCIBILITY`, and fails the run on any `DIFFERS`, so a dry run goes red and a tag publishes nothing.
  On a mismatch it uploads both archives of the target as the `mismatch` artefact.
- A release attaches `REPRODUCIBILITY` beside the three archives; `SHA256SUMS` lists it and the attestation covers it.
- The release archive exposes the dependency build and the command it was made from, so the workflow can ask the store about each.
- The verification guide says what two hosted runners agreeing does and does not show, and what the macOS build reads from the runner; `CONTRIBUTING.md` says how to read a mismatch.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `release-distribution`: every target is built twice and published only when both builds agree, and the release records the comparison.

## Impact

- `.github/workflows/release.yml`, `modules/flake/release/default.nix` (passthru only; no derivation changes), `docs/guides/verifying-a-release.md`, the "Cutting a release" section of `CONTRIBUTING.md`.
- A release run takes six build jobs instead of three, each compiling safix and its dependencies without the project cache.
- 0.6.0 is the first release that can carry `REPRODUCIBILITY`.
