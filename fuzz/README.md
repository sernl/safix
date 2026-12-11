# Fuzzing the hand-written readers

Each target here is one row of `safix_core::fuzzing::INVENTORY`, and each calls the same oracle function that `safix-rs-test` runs as a seeded property test and as a replay of the inputs committed under `corpus/` and `regressions/`.
An oracle asserts what a right answer looks like: a round trip, a comparison with a pinned reference, or that a strict reader accepts only what its writer writes.
What each target must assert is in `openspec/specs/parser-assurance/spec.md`, and the design and the table of targets are in `openspec/changes/archive/2026-12-13-fuzz-parsers/design.md`.

Nothing in `nix flake check` runs a fuzzer.
Fuzzing runs only when you start it, for a bounded time, and what it finds comes back as a committed input that every check replays.

## Running a target

From the repository root:

```sh
nix run .#fuzz -- age_header          # one target for 60 seconds
nix run .#fuzz -- age_header 300      # one target for 300 seconds
nix run .#fuzz -- all                 # every target in turn, 60 seconds each
```

The app writes each run's output to `logs/fuzz-<target>-<timestamp>.log` and fails if the log contains the canary.

To work by hand, enter the shell and call `cargo fuzz` yourself:

```sh
nix develop .#fuzz
cargo fuzz list
cargo fuzz run --sanitizer none template -- -max_total_time=60
```

The shell carries the same pinned stable `rustc` the checks use and nothing that unlocks unstable features.
With `--sanitizer none`, `cargo fuzz` 0.13.2 passes only stable options: `-Cpasses=sancov-module`, the `-Cllvm-args=-sanitizer-coverage-*` and `-simplifycfg-branch-fold-threshold=0` options, `--cfg fuzzing`, `-Cdebug-assertions` and `-Ccodegen-units=1`.
Targets run without a sanitizer: every crate of ours forbids unsafe code, so AddressSanitizer would only watch dependencies, and it would need `-Zsanitizer`, which the stable compiler refuses.

## Reading a finding

A failing input is written to `fuzz/artifacts/<target>/`, which git ignores.
Replay it and read the assertion that failed:

```sh
cargo fuzz run --sanitizer none <target> fuzz/artifacts/<target>/<file>
```

## Promoting a finding

1. Minimize it: `cargo fuzz tmin --sanitizer none <target> fuzz/artifacts/<target>/<file>`.
2. Copy the minimized input to `fuzz/regressions/<target>/<short-name>`.
3. Confirm the replay fails: `cargo test -p safix-core --lib fuzzing::replay`.
4. Fix the reader, and confirm the replay passes.
5. Commit the input together with the fix.

Inputs the corpus grew during a run are committed only after `cargo fuzz cmin --sanitizer none <target>`, and only when they add coverage, so the replay stays small.

## The canary

Every target over a reader that handles a value plants `SAFIX_FUZZ_` followed by `CANARY_DO_NOT_LOG` in each value, and fails when it appears in a refusal's rendering.
An input that already contains the canary is skipped, so a canary in output can only have come from a value.
No committed input may contain it: `safix-rs-test` scans `corpus/` and `regressions/`, and the app scans its log.

## Adding a target

A new hand-written reader of bytes someone else can write gets, in the same change:

- an oracle module under `crates/safix-core/src/fuzzing/` with its property tests;
- a row in `INVENTORY`;
- one or two seed inputs under `corpus/<target>/`;
- a `[[bin]]` here and `fuzz_targets/<target>.rs`.

`safix-rs-test` fails when a replayed row has no seeds or a seed directory names no row, and `safix-fuzz-lints` fails when the `[[bin]]` list and the seed directories disagree.
