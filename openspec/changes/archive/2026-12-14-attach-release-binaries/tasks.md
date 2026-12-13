# Tasks

Builds ran from a `path:` copy of the working tree (`/tmp/safix-rel`), because the new files were not yet tracked.

## 1. The standalone command and its archive

- [x] 1.1 Add `modules/flake/release/default.nix` with `packages.safix-standalone` (crane over `pkgsStatic` on linux, native with `-dead_strip_dylibs` on darwin, `allowedReferences = [ ]`, the vendor directory remapped) and `packages.safix-release-archive`, and register it in `flake.nix`.
  `nix build path:/tmp/safix-rel#packages.x86_64-linux.safix-release-archive` built `safix-0.5.1-x86_64-unknown-linux-musl.tar.gz`, 3348954 bytes.
- [x] 1.2 Confirm the x86_64 command is static and names no store path.
  `file`: `static-pie linked`; `ldd`: `statically linked`; `readelf -l` shows no `INTERP`; `strings | grep -E '/nix/store/[0-9a-z]{32}-'` prints nothing.
  The two remaining `/nix/store` strings are the bare directory name in the command's own source, which it reasons about.
- [x] 1.3 Confirm the store-path remap is needed.
  Observed: with `--remap-path-prefix=/nix/store=/store` only, the build failed `allowedReferences` naming `…-vendor-cargo-deps`, and 146 strings named `/store/<hash>-vendor-cargo-deps/…`; with the vendor directory remapped it builds.
- [x] 1.4 Run the archived command outside the store environment with the host's `sops`, `age` and `git` on `PATH`, in a scratch repository and `HOME`.
  `--version` printed `safix 0.5.1`; `init --from .env --user tester --yes`, `import --delete-source --yes tester .env`, `run --all -- printenv DATABASE_URL` (printed the value) and `check` (exit 0, two notes that `sops` and `age` came from `PATH`) all succeeded.
- [x] 1.5 Rebuild the command and the archive with `nix build --rebuild`.
  Both exited 0: the second build of each matched the first byte for byte on one machine.
- [x] 1.6 Build the aarch64-linux and aarch64-darwin archives.
  First run (GitHub Actions run 49130149527, commit `3f387f2c`): both failed in the dependency build, not in the command.
  crane passed `allowedReferences = [ ]` down to `buildDepsOnly`, whose `target.tar.zst` names the vendor directory (and, on darwin, `dummyBuild.rs`): `output '…-safix-standalone-deps-static-aarch64-unknown-linux-musl-0.5.1' is not allowed to refer to … -vendor-cargo-deps`.
  x86_64 passed with the same setting; why was not established, and the likely reason, not observed, is that no store hash survived the zstd compression of that output.
  Fixed by building the dependencies with `craneLib.buildDepsOnly` explicitly and setting `allowedReferences` on the command only.
  `nix eval` of `packages.<system>.safix-standalone` shows `allowedReferences = [ ]` on the command and unset on its dependency build for all three systems; at `3f387f2c` it was `[ ]` on both.
  After the fix, GitHub Actions run 49134702362 (workflow `release`, branch push of `ff466d06`) built both: `build (aarch64-unknown-linux-musl)` and `build (aarch64-apple-darwin)` succeeded, the first logging `safix-release-static> ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked`, and each archived command, run outside the store, reported `safix 0.5.2`.

## 2. Checks

- [x] 2.1 `checks.safix-release-archive` (every platform): members, `--version`, no store path.
  Passed on x86_64-linux.
- [x] 2.2 Drill: append a store path to `INSTALL` in the archive build.
  Observed red: `/nix/store/…-hello-2.12.3` then `the archive names the store paths above`; restored and compared with `diff`.
- [x] 2.3 `checks.safix-release-static` (linux): no interpreter, no `NEEDED`, `--version`.
  Passed on x86_64-linux.
- [x] 2.4 Drill: point the check at the dynamically linked unwrapped `packages.safix` binary.
  Observed red: `…/bin/.safix-wrapped requests a program interpreter`; restored.
- [x] 2.5 `checks.safix-release-system-libraries` (darwin): `otool -L` lists only system libraries and `otool -l` no store run path.
  Run 49134702362 built it in `build (aarch64-apple-darwin)`: its `otool -L` output names one library, `/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.100.2)`, no `/nix/store` path, and its `LC_RPATH` test printed nothing; the workflow's own `otool -L` of the archived command lists the same single line.

## 3. The release workflow

- [x] 3.1 Write `.github/workflows/release.yml`: gate, build matrix, publish; actions pinned by SHA; empty top-level permissions.
  `actionlint` exit 0; `zizmor --persona=pedantic` (online) reports no findings.
- [x] 3.2 `shellcheck` every `run:` script.
  `shellcheck -s bash` on the extracted scripts: no findings.
- [x] 3.3 Drill the gate in a scratch clone.
  `TAG=v0.5.1` at the release commit passed; `TAG=v0.5.0` against `Cargo.toml` 0.5.1 failed `tag v0.5.0 does not name the workspace version 0.5.1`; a tag on a commit off `main` failed `… which is not on main`.
- [x] 3.4 Drill the publish completeness step.
  Two archives: failed `no archive for aarch64-apple-darwin at version 0.5.2`; three: wrote `SHA256SUMS`.
- [x] 3.5 Drill the build job's outside-the-store step on the x86_64 archive.
  Passed on the real archive; with the dynamic binary repacked into it, failed `ldd reports a dynamic executable`.
- [x] 3.6 A dry run of the release workflow on a branch, with all three archive builds green.
  Run 49130149527 built `safix-0.5.1-x86_64-unknown-linux-musl.tar.gz` (3407211 bytes, sha256 `73a9fd39…acba8`); a local `nix build "git+file://…?rev=3f387f2c…#safix-release-archive"`, compiled on another machine with no cache holding the command or its dependency build, gave the same sha256.
  Run 49134702362 (branch push of `ff466d06`): all three builds succeeded, `tag names a release of main` and `publish` were skipped, and the artefacts were `safix-x86_64-unknown-linux-musl` 3,400,082 bytes, `safix-aarch64-unknown-linux-musl` 3,183,623 and `safix-aarch64-apple-darwin` 2,907,563.
- [x] 3.7 Recorded, not observed: the tag run that publishes 0.5.2 happens after the release commit that archives this change, so its publication is unobserved here.
  It is observed at the first tagged release, `v0.5.2`, and recorded in that release's notes.

## 4. Documentation

- [x] 4.1 README install section leads with the archive, then cargo; `docs/guides/verifying-a-release.md`; `CONTRIBUTING.md` "Cutting a release".
- [x] 4.2 `openspec validate attach-release-binaries --strict`.
