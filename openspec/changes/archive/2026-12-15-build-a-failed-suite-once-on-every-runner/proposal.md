## Why

A run of the check workflow with one failing integration test was cancelled at the 90-minute limit on both linux legs.
Only the macOS leg built the suite first and took it and its dependants out of the build when it failed; on linux every check built from the suite asked nix for it again, and nix rebuilt the failed suite for each of them.
The failure that most contributors will meet, a red test on linux, ended in a cancelled job with no clear failure.

## What Changes

- Every leg of the check workflow builds `checks.safix-integration` first, in a step of its own.
- Where it fails, the leg takes the suite and every check whose derivation has it among its requisites out of the build, names them in the job summary, builds every other check, and fails the job in a step after the build.
- The envelope-skip scoping stays on macOS, and the hypervisor scoping stays on linux; the build step removes the union of whatever the scoping steps name in one `--select` expression.
- The linux legs still require the envelope: the suite is built after the step that lets bubblewrap have a user namespace, and `SAFIX_TEST_REQUIRE_SANDBOX` is unchanged.

## Impact

- `.github/workflows/check.yml` and the paragraph on it in `CONTRIBUTING.md`.
- Contributors only; nothing the runtime does changes.
