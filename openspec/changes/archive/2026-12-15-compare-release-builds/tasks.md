# Tasks

## 1. The workflow

- [x] 1.1 Build each target on two runner images, with cache.nixos.org as the only substituter.
  `.github/workflows/release.yml` `build` matrix: six legs; the `extra-substituters` line for the project cache is gone. Run 49262459610 (v0.5.3) had substituted the check outputs `safix-release-archive` and `safix-release-static` from that cache, though it built the archive, the command and the dependency build on each runner.
- [x] 1.2 Fail a build job whose store did not build the archive, the command or the dependency build itself.
  The step reads `ultimate` from `nix path-info --json`. Observed here: a path built locally reports `[true]`; a path built on the remote builder and copied in reported `ultimate: false`.
- [x] 1.3 `compare`: one verdict per target, `REPRODUCIBILITY`, the job summary, a `mismatch` artefact, and failure on any `DIFFERS`.
  Drill on the extracted script with fake builds: macOS pair differing gave `::error::the two builds of aarch64-apple-darwin differ…`, `mismatched=true`, both archives under `mismatch/aarch64-apple-darwin/<runner>/`, and only two archives in `release/`; all pairs equal gave `mismatched=false` and three archives; a missing second build gave `expected two builds of aarch64-apple-darwin, found 1`.
- [x] 1.4 `publish` downloads `release` only, requires three archives and a record marking every target `REPRODUCED`, and checksums and attests the record.
  Drill: a record with one `DIFFERS` line failed `REPRODUCIBILITY does not record aarch64-apple-darwin as reproduced`; the agreeing record passed and wrote `SHA256SUMS` over four files.
- [x] 1.5 Lint.
  `actionlint` exit 0 (it does not know the `ubuntu-26.04` labels, so the first x86_64 runner is `ubuntu-latest`); online `zizmor --persona=pedantic`: no findings; `shellcheck -s bash` on every extracted `run:` script: clean.
- [x] 1.6 A branch dry run showing six builds and `REPRODUCED` for every target.
  Observed in run 49379939004: six build jobs green, each printing three `built here` lines, and `REPRODUCED` for x86_64 Linux (`ubuntu-24.04`, `ubuntu-latest`), ARM64 Linux (`ubuntu-22.04-arm`, `ubuntu-24.04-arm`) and macOS (`macos-15`, `macos-26`).
  The publication of `REPRODUCIBILITY` by a tag run is not observed before the first tagged release that carries it.

## 2. The flake

- [x] 2.1 Expose `standalone` and `cargoArtifacts` through the archive's `passthru`.
  `nix eval` of `.#packages.<system>.safix-release-archive{,.standalone,.cargoArtifacts}.outPath` gives a path for all three systems; `nixfmt --check` and `nix-instantiate --parse` pass. `passthru` does not change any derivation.

## 3. Documentation

- [x] 3.1 `docs/guides/verifying-a-release.md`: the record, what two hosted runners agreeing shows and does not, what the macOS build reads from the runner.
  The darwin host inputs are from `__impureHostDeps` of the `aarch64-darwin` standalone derivation; the SDK is `apple-sdk-14.4` from `stdenv.defaultBuildInputs`, fetched from Apple's `CLTools_macOSNMOS_SDK.pkg`.
- [x] 3.2 `CONTRIBUTING.md` "Cutting a release": the two builds, how a mismatch fails and how to read it with diffoscope.
- [x] 3.3 `openspec validate compare-release-builds --strict`.
