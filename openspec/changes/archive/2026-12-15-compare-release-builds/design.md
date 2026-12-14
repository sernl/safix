# Design

## D1. What independent means here

Both builds of a target run on GitHub's hosted runners, from the same commit, the same workflow and the same toolchain binaries from cache.nixos.org.
What differs is the machine and the runner image: Ubuntu 26.04 against 24.04 on x86_64, 24.04 against 22.04 on ARM64, macOS 26 against macOS 15 on Apple silicon (the arm64 images the runner-images catalogue lists; `macos-14` is no longer offered).
That is weaker than a rebuild by another party, and the guide says so.
On Linux the build runs in Nix's sandbox, so the image contributes little beyond the kernel; on macOS the build takes `/bin/sh`, `libSystem` and `libunc` from the host, as the darwin standard environment's `__impureHostDeps` declares, and the check workflow records that the runner builds without Nix's sandbox.
The SDK is nixpkgs' `apple-sdk` 14.4 from Apple's Command Line Tools package, pinned by hash, not the runner's Xcode.

## D2. Neither build can be handed the other's result

The release workflow's only substituter is cache.nixos.org, the installer's default; the project's cachix cache, which `check.yml` pushes to, is no longer configured here.
A run before this change substituted the check outputs `safix-release-archive` and `safix-release-static` from that cache, though not the archive itself.
Each build job asks `nix path-info --json` for the `ultimate` field of the archive, the command and the dependency build, which the store sets only on paths built locally, and fails unless all three are true.
Dependencies cache.nixos.org serves (rustc, cargo, the musl toolchain, the SDK) are shared by both builds by design.

## D3. A mismatch fails the run

`compare` writes the verdicts first, uploads both archives of any differing target as `mismatch`, then fails.
`publish` needs `compare`, so a tag whose builds differ publishes nothing; it also refuses a `REPRODUCIBILITY` that does not record every target as `REPRODUCED`.

## D4. The record is an asset, checksummed and attested

`REPRODUCIBILITY` is attached to the release, listed in `SHA256SUMS`, and attested with the archives.
It is not written into the release body, which a person writes by hand.
`publish` still has no checkout and the same three permissions; it now downloads one artefact, `release`, which `compare` assembles from the first build of each target, so it handles exactly three archives and the record.
