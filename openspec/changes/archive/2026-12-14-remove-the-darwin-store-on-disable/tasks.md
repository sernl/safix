# Tasks

## 1. Removal

- [x] 1.1 Add `safix.removal` and append it to `postActivation` when the module is disabled.
  `nixfmt` and `nix-instantiate --parse` pass on `modules/consume/darwin.nix`.

## 2. Checks

- [x] 2.1 Read the removal from a disabled and an enabled evaluation in `checks.safix-darwin-module`.
  `nix build .#checks.x86_64-linux.safix-darwin-module` passed; drill: replacing the identity copy's `rm -f` with `true` turned `identityCopyFirst` false.
- [x] 2.2 Add `checks.safix-darwin-removal`, shellcheck over the removal as bash.
  `nix build .#checks.x86_64-linux.safix-darwin-removal` passed; drill: unquoting `$safixReal` in the `rmdir` failed it with SC2086.

## 3. Not observed

- [x] 3.1 Recorded, not observed: the removal has not been run on a Mac before release, so whether macOS lets activation unmount the store, and what the removal prints there, is unobserved.
  It is observed by step 16 of `docs/guides/runbooks/nix-darwin-first-activation.md`, recorded in rows D15 (the removal's `safix:` lines, and the installer daemon, link, log and store gone) and D16 (whether `umount` succeeded during activation; if not, that the store was empty and the printed command finished it).
