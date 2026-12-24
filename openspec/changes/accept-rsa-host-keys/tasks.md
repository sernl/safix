# Tasks

## 1. Recipients

- [x] 1.1 Refuse an `ssh-rsa` recipient under 2048 bits with `safix::rsa_recipient_too_small`, in `adduser`, the writes and a migration plan.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds an_rsa_recipient`.
  Done: passed.

## 2. Hosts

- [x] 2.1 Add `safix.identity.deriveHostKeyTypes` on NixOS and nix-darwin, defaulting to `[ "ed25519" ]` so no existing host's derived identities change, and hand a derived RSA key to sops and age unconverted.
  Verify the installer identity check pins the default to the ed25519 key alone, `[ "ed25519" "rsa" ]` to both in that order and `[ "rsa" "ed25519" ]` to the reverse, and that the consumption, examples-profiles and portability checks keep their 0.6.1 expectations.
- [x] 2.2 Upload an RSA host key to `etc/ssh/ssh_host_rsa_key` and refuse one whose public half is not the declared line.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds an_rsa_host_key`.
  Done: passed.

## 3. Documentation

- [x] 3.1 Document `deriveHostKeyTypes` in the profile options, the RSA host key path with its minimum size in the migration guide, and ed25519-only derivation by default in the unattended-hosts guide and the machine recipient reference.
- [x] 3.2 Verify `openspec validate accept-rsa-host-keys --strict`.
