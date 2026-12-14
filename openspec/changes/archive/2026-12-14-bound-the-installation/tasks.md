# Tasks

## 1. Can a stop leave a partial generation

- [x] 1.1 Read the publication path in `crates/safix-core/src/install.rs` for what a kill at each point leaves behind.
  The new generation is written into its own directory and published by one atomic rename of the store's symlink; external links resolve through that symlink, so a link created before the rename names a value that is not yet published rather than a partial one.
  A kill before the rename leaves the previous generation published, and the unpublished directory (mode 0700) and any `.safix-link-<pid>-<n>` temporary directory are removed by the next run.
  A kill after the rename and before the restart and reload signals are propagated leaves the new generation whole but loses those signals until the watched values next change.
  No code change was needed.

## 2. The option and the bound

- [x] 2.1 Declare `safix.installer.timeout` (`null` or a positive integer, default 300) at every scope.
- [x] 2.2 Run `safix install` under coreutils `timeout --kill-after=10` in the NixOS install scripts (units and activation), the home-manager unit and activation, and the nix-darwin activation and launchd job.
  On status 124 or 137 the script prints the line naming the option and exits with that status.
- [x] 2.3 Document the option in `docs/reference/profile-options.md` and what a stop looks like in the nix-darwin and unattended-hosts guides.

## 3. Checks

- [x] 3.1 `checks.safix-installer-refusals` and `checks.safix-darwin-module` find the default bound in the NixOS and nix-darwin install scripts.
- [x] 3.2 `checks.x86_64-linux.safix-installer-vm` switches a booted host to a specialisation whose installer sleeps, with a five-second bound.
  The switch exits 4, the unit's main status is 124, the journal carries the line naming the option, and the published generation and values are the previous ones.
  Drill: with the bound set to `null` the step fails, the switch running into the test's own three-minute bound.
- [x] 3.3 Recorded, not observed: the bound firing under home-manager or on nix-darwin has not been run; only the script text is checked there, so on those two the stop is unobserved.
