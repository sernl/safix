# State of the 0.7.0 release candidate

Recorded on 2026-12-27.
0.7.0 is not released: there is no `v0.7.0` tag, and `main` is at 0.6.2 (`02d7bc88`).
The `## [0.7.0]` section of `CHANGELOG.md` and the version in `Cargo.toml` describe the candidate, not a published release.

## Where the work is

| Branch | What it holds |
|---|---|
| `release-0-7-0` | The candidate: one release commit on 0.6.2, then the corrections made after each CI run |
| `integration-0-7-0` | The history the release commit was made from, 229 commits on 0.6.2 up to `eb5cf45f`, with every feature branch merged into it, the same corrections since, and this note |

Only this note is in the one and not in the other, so that the commit CI passes is the commit that is tagged.

## What was verified before the first CI run

On `cea1854d`, whose tree is that of the release commit `4d84378d`:

- `cargo fmt --all --check`, and clippy with warnings denied, on both crates and all targets;
- 952 tests of `safix-core`;
- 1088 tests of `safix`, once with the default identities and once with `SAFIX_TEST_IDENTITY_KIND=classic`;
- evaluation of all 456 checks for x86_64-linux.

## The first CI run

On `4d84378d` the `release` and `guide-ci` workflows passed; the `release` workflow built each of its three targets twice with equal hashes.
The `check` workflow did not pass: its three `build` jobs were cancelled at the limit of 90 minutes.

Causes found in its log, each fixed on both branches:

- `closed_stream.rs` waited without a limit for a pipe to close, and hung on macOS.
- `safix-example-without-nix` waited for over an hour on a question nobody answered, which used up most of the Linux limit.
- The suite's reruns with age 1.4.0 lacked the `cargo` one test drives, and tests of raw age files with a classic recipient did not ask for classic identities.
- `safix-consumption-gate-guard` did not list the new checks that run on Linux only.
- `safix-examples-audiences`, `safix-consumption`, `safix-storage` and `safix-namespace` failed; the commits after `cea1854d` hold their corrections.
- `safix-json-schemas` failed because `safix schema check` did not define `generated_orphan`.
- The migration receipt carried an undocumented `order` field.

The `build` limit is now 180 minutes, and a builder silent for 30 minutes fails.

## What was verified after those fixes

On `eb5cf45f`, x86_64-linux only, each check that had failed was built and passed, and so did `safix-integration`, `safix-integration-age-1-4-0`, `safix-integration-hybrid` and `safix-integration-hybrid-age-1-4-0`.

## What is not verified

- The third CI run, on `25f0cf68`, passed on aarch64-darwin and x86_64-linux and failed on aarch64-linux, where the second had passed.
  Two failures there were intermittent.
  A test in `syscall_proof.rs` read another test's live staging directory as residue, because both staged the same marker value; safix left nothing behind.
  One `secret-tool store` was refused, which libsecret before 0.21.8 causes now and then where it is built with GnuTLS, as nixpkgs' 0.21.7 is; safix now stores again and takes a value only once two readings agree.
  Against the real `secret-tool` 0.21.7 and gnome-keyring 50.0, of 1000 pushes and 1000 pulls the build without that correction refused 12 and 8, and the build with it none; neither took a wrong value.
- The fourth, fifth and sixth CI runs had no failing test.
  The fourth, on `78d335a9`, passed on aarch64-linux and aarch64-darwin and lost its x86_64-linux runner while four builds stalled together, which reads as memory exhaustion.
  The fifth, on `2b7420b9`, limited the evaluator to 4 GiB, too little for `safix-installer-ordering`, which was the only one of 456 checks to fail on x86_64-linux and the only one to fail on aarch64-linux; aarch64-darwin passed.
  The limit is now 8 GiB, and the sixth run, on `3c95c30d`, passed every check each runner can run but two, the VM checks on x86_64-linux included.
  The two are `safix-rs-clippy` and `safix-fuzz-lints`, over a name without backticks in a comment.
- `nix flake check` has never completed locally on this tree. Two runs were interrupted, with no failure up to that point.
- Many store targets were tested only against stand-ins. `docs/guides/coming-from-secretspec-providers.md` and each target's guide say what was observed.

## What remains before the release

1. The `check` workflow passes on all three platforms for the head of `release-0-7-0`.
2. That commit goes to `main`, is tagged `v0.7.0` and published, and the downloaded archives are checked against `SHA256SUMS` and their attestations.
