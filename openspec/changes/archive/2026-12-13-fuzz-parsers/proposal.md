# Proposal

## Why

safix reads several byte formats with parsers it wrote itself rather than took from a crate: the age header and its ASCII armor, base64, the kernel mount table, the public sops metadata of four document formats, the pass entry body, the installer's template placeholders, and the plaintext bookkeeping records committed beside the tree.
Every one of them reads bytes that someone other than the operator can influence: a teammate's commit, a pulled ciphertext file, a pass store entry written by another program, the mount table of a host being activated.
Each has a handful of example tests and a few have a property test; none is driven by generated input against an oracle that would notice a wrong answer, and nothing records which readers exist, so a new one can arrive without coverage.
The comparison with secretspec (`docs/notes/research/secretspec-comparison-2026-12.md`, item 7 of what safix lacks) found it fuzzes its wire boundary and rejects any conformance transcript containing a canary; the sibling changes now add four more readers of untrusted text (`safix.toml`, the composed-value template, dotenv import, and the provider protocol's frames), which makes this the moment to settle how a parser here is covered.

## What Changes

- A committed inventory of every hand-written reader of untrusted bytes in the workspace, one row per reader, naming its input source, its oracle and where it runs; the inventory, the committed corpus directories and the fuzz crate's targets are checked against one another, so a row without a target, a target without a corpus, or a corpus without a row turns a check red.
  Whether a new reader has a row at all is a review obligation the spec states, not something a check can infer from source.
- Each oracle runs three ways from one definition: as a bounded, seeded property test inside the existing `safix-rs-test` check on every `nix flake check`; as a replay of every committed corpus and regression input in that same check; and on demand as a libFuzzer target, time-boxed, from a separate development shell and a non-default flake app.
- The on-demand fuzzer is compiled by the same pinned stable `rustc` the flake builds with, with no unstable flags, so the repository still compiles with exactly one toolchain.
- The fuzz crate sits outside the cargo workspace with its own lock file, restates the workspace lint set, forbids unsafe code, and is held to the same `deny.toml` by a check of its own, so `libfuzzer-sys` never enters the shipped graph and is still reviewed.
- A canary discipline for every reader that handles a value: generated values carry a fixed canary, and no refusal's rendering, no committed corpus or regression file, and no fuzz run's log may contain it.
- Two readers are tightened to the contract their documentation already states, because the canonical-acceptance oracle rejects them as written: the stamp record reader accepts `created=+5` and leading zeros, and the definition record reader accepts surrounding whitespace and any non-empty text as a digest (the latter is raised as an open question rather than changed).
- Crane's source filter keeps the corpus and regression directories, which it would otherwise drop the way it drops `crates/safix-core/proptest-regressions/model.txt` today, and the replay test refuses an empty corpus so a filter that drops them is a red check rather than a vacuous green one.

## Capabilities

### New Capabilities

- `parser-assurance`: which readers of untrusted bytes must carry generated-input coverage, what counts as an oracle, what runs on every check versus on demand, how a fuzzing finding becomes a committed regression input, and the canary rule for readers that handle values.

### Modified Capabilities

- `rust-supply-chain`: the one-toolchain requirement gains a scenario covering the fuzzer's build, the no-panic lint requirement extends its lint set to the fuzz crate, and the dependency-review requirement extends to the fuzz crate's separate lock file.

## Impact

- `crates/safix-core/src/fuzzing/` (new, compiled under `cfg(test)` and under the `fuzzing` configuration flag): one oracle function per reader, the inventory, and the replay test.
- `crates/safix-core/src/stamps.rs`: the reader refuses a sign or a leading zero.
- `crates/safix-core/src/lib.rs`: the `fuzzing` module under `cfg(any(test, fuzzing))`, which adds no dependency; root `Cargo.toml` declares the `fuzzing` configuration and excludes `fuzz`.
- `deny.toml`: a licence exception allowing NCSA for `libfuzzer-sys` alone.
- `fuzz/` (new): `Cargo.toml` with its own `[workspace]` and `Cargo.lock`, one target per oracle, `corpus/<target>/` seeds and `regressions/<target>/` findings, and a README.
- `modules/flake/rust.nix`: the source filter keeps `fuzz/corpus`, `fuzz/regressions` and `crates/safix-core/proptest-regressions`; `safix-rs-test` gains `pkgs.coreutils` as the pinned reference.
- `modules/flake/fuzz.nix`, imported by `flake.nix`: three new checks, `safix-fuzz-lints`, `safix-fuzz-deny` and `safix-fuzz-audit`; a `fuzz` development shell; a non-default `apps.fuzz` that runs one target for a bounded time.
- `CONTRIBUTING.md`: how to run a target and promote a finding.
- No change to any verb, refusal code, Nix module option or on-disk format other than the stamp reader's narrower acceptance, which no record `safix` writes is affected by.
- New dependency: `libfuzzer-sys` in the fuzz crate only, reviewed by `safix-fuzz-deny` and `safix-fuzz-audit`; no new dependency in the shipped graph.
