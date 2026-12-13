# Proposal

## Why

The macOS job of the check workflow excludes the integration suite and every check built on it, 251 of the darwin checks on the 0.5.1 release run.
A GitHub macOS runner refuses to apply a `sandbox-exec` profile, so every test that runs a generator fragment fails there, the single suite derivation fails with them, and every per-test check fails for want of a suite.
The result is that the darwin code added since (launchd `kickstart`, disk-staging acknowledgement for `upload`, `run` and `generate`, the card-session helper, memory-backing detection) has never run in an integration test on a Mac.

## What Changes

- Each test that runs a generator fragment asks the runtime's own envelope probe, by running `safix generate` once per test binary, whether the envelope can be applied.
  Where it cannot, the test is skipped with the line `skipped for want of the envelope: <target>::<test>`, written past libtest's capture and appended to the file `SAFIX_TEST_SKIP_LOG` names.
- `SAFIX_TEST_REQUIRE_SANDBOX` turns that skip into a failure.
  Every linux check sets it; darwin checks do not, because nothing an evaluation can read tells a Mac from a runner.
- `checks.safix-integration` prints how many tests were skipped and names them, and keeps the list in `share/safix/envelope-skips`.
- Every check that runs one test of the suite carries `passthru.suiteTest` naming its target and filter.
- The macOS job builds the suite and every check derived from it, leaves out only the checks whose single test the suite skipped, and puts the skipped tests and the excluded checks in the job summary.
- Tests that assumed linux are made portable or gated with their reason: the editor's argument-vector observation, `harness::descendants` and `harness::process_name`, and the `process_delivery` canary scans and session-leading interrupts.
- On darwin the harness gives `rotate`'s minting form the disk-staging acknowledgement it already gives `edit`, `generate`, `enroll` and `upload --to`.
- The darwin envelope's profile lets a fragment read its own `/dev/fd`, read-only, as nix's own darwin build profile does; the descriptor-isolation test lists descriptors through `/dev/fd` on every platform (its `/proc/$$/fd` probe compared nothing on linux too) and fails if either probe lists none.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `behavioural-suite`: a test the runner cannot give the generator envelope is a recorded, counted skip, and a failure wherever the envelope is required.
- `secret-generators`: the darwin envelope allows a fragment to read its own descriptor directory and nothing more of `/dev/fd`.

## Impact

- `crates/safix/tests/harness/mod.rs` and the nine test files that run fragments.
- `modules/flake/checks/integration.nix`, `modules/flake/rust.nix` (the `safix-integration` block), `modules/flake/checks/envelope.nix`, `modules/flake/checks/process-delivery.nix`.
- `.github/workflows/check.yml` and the macOS paragraph of `CONTRIBUTING.md`.
- `crates/safix-core/src/sandbox.rs`: one read-only rule in the darwin profile, its unit assertion, and a doc comment moved back onto `bubblewrap_runs`.
- No linux check asserts less: every skip on linux fails the check that met it.
