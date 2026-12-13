# Design

## D1. The flake builds the archives; the workflow only publishes them

The standalone command and its archive are flake outputs, so a contributor reproduces a release archive with `nix build .#safix-release-archive` and the checks that hold it run in `check.yml` as well as in the release workflow.
The workflow adds only what needs GitHub: runners per platform, the checksums file, the attestation and the upload.

## D2. Static musl on linux through `pkgsStatic`, system libraries on darwin

Linux uses crane over the pinned nixpkgs' `pkgsStatic`, whose musl toolchain cache.nixos.org already serves for both architectures; no new flake input is needed.
crane sets up the cross environment itself.
darwin has no static libc, so the command is built natively with `-dead_strip_dylibs`, which drops a library the link named and no symbol uses, and `allowedReferences = [ ]` fails the build if any store path survives.

## D3. The standalone command is the bare command

It is built from `packages.safix`'s own source attribute, so the two builds cannot disagree about which files are embedded, and it is not wrapped.
It finds `sops`, `age`, `age-keygen` and `git` on `PATH`, or `sops` and `age` where `SAFIX_SOPS` and `SAFIX_AGE` say, and `safix check` reports each tool it took from `PATH` (`crates/safix-core/src/check.rs`, `tools`).
No minimum tool version is enforced by the code; the README states the versions each release is tested against.

## D4. Store paths are remapped, not blanked

Panic locations compiled into dependency code carry the vendored source path.
crane's fixup would blank its hash, which still leaves `/nix/store/eeee…` in the binary.
`--remap-path-prefix=<vendor dir>=/cargo/vendor` rewrites it before it is written.
The command's own sources name the bare directory `/nix/store` as a literal; the assertions match a hash-named store path rather than that literal.

## D5. One publishing order that cannot race

The workflow never creates the tag.
On a tag it creates the release if absent and otherwise uploads with `--clobber`, falling back to upload if a release appears between the check and the create.
A person writes the notes with `gh release create` before the run publishes or `gh release edit` after it.

## D6. Authority

Top-level permissions are empty.
The gate and build jobs read; only `publish` holds `contents: write`, `id-token: write` and `attestations: write`, and it checks out nothing, so no repository code runs with those.
The build jobs substitute from the public caches and hold no cache credential, so no trigger can write a cache.

## D7. No SBOM, no notarisation

The repository produces no software bill of materials, and the release publishes none.
The macOS command is not signed with a Developer ID or notarised; the verification guide gives Apple's documented route for running it and marks what was not observed.
