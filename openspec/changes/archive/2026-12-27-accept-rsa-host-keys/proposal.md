# Proposal

## Why

agenix encrypts to any SSH public key a rule names, so a host migrated from it that has only an RSA host key has its files wrapped to an `ssh-rsa` line.
safix accepted `ssh-rsa` recipients without a size floor, never derived a host identity from an RSA host key, and `safix upload` wrote ed25519 host keys only, so such a host could not decrypt what was migrated for it.
Deriving RSA keys on every host would change the identity list of every existing host for the sake of a few; it has to be asked for.

## What Changes

- An `ssh-rsa` recipient under 2048 bits, the smallest age and sops encrypt to, is refused with `safix::rsa_recipient_too_small` wherever a recipient is taken, a migration plan included, before anything is written.
- `safix.identity.deriveHostKeyTypes`, a list of `"ed25519"` and `"rsa"` in the order they are tried, chooses which host keys `deriveHostKeys` derives from, on NixOS and nix-darwin.
  The default is `[ "ed25519" ]`, which is what every host derived before; `"rsa"` is opt-in.
- The installer hands a derived RSA key to sops and age directly instead of converting it with `ssh-to-age`.
- `safix upload` writes an RSA host key to `etc/ssh/ssh_host_rsa_key` and its `.pub`, and refuses an RSA key whose public half is not the declared recipient.

## Impact

- `crates/safix-core/src/recipient.rs`, `openssh_key.rs`, `upload.rs`, `install.rs`, `migrate.rs`, `ciphertext.rs`, `key_fixtures.rs`, `error/{mod,code,prose}.rs`.
- `modules/consume/installer.nix`, `modules/consume/darwin.nix`.
- `modules/flake/checks/installer.nix`, `consumption.nix`, `examples-profiles.nix`, `portability.nix`.
- `crates/safix/tests/recipient_kinds.rs`.
- `docs/reference/profile-options.md`, `docs/reference/declarations.md`, `docs/reference/refusals.md`, `docs/guides/unattended-hosts.md`, `docs/guides/migrating-from-sops-nix-and-agenix.md`.
