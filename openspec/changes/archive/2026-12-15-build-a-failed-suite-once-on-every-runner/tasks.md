## 1. The workflow

- [x] 1.1 Build `checks.safix-integration` first on every leg, and on failure take it and its dependants out of the build and fail the job after the build.
  `actionlint` with `shellcheck` on `.github/workflows/check.yml`: clean.
- [x] 1.2 Remove the union of the failed suite's, the envelope-skip and the hypervisor exclusions in one `--select` expression.
  The build step's composition, evaluated with `nix eval` against an attribute set of `safix-integration`, `dep`, `vm` and `lint`: nothing named left all four, the hypervisor set alone removed `vm`, the suite set alone removed `safix-integration` and `dep`, and both removed all but `lint`, with `dep` named twice.
- [x] 1.3 A run with a failing suite on the throwaway branch shows each linux leg building the suite once and failing in the step after the build.
  Observed in run 49379951784: on x86_64-linux the suite was built once, 268 names were left out, the build step was green and the following step failed the job, 43 minutes in all; aarch64-linux failed the same way in 28 minutes.
  The run before this change (49290190509) had both linux legs cancelled at the 90-minute limit.

## 2. Documentation

- [x] 2.1 Say in `CONTRIBUTING.md` that every leg builds the suite first and handles its failure the same way.
