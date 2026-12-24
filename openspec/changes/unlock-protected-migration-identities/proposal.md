# Proposal

## Why

agenix-rekey's master identities are often passphrase-protected age files.
`safix migrate` handed such a file to `age` once per raw age source, so the passphrase was asked for once per file, and `sops` cannot read a passphrase-protected identity file at all, so a SOPS source or destination could not be opened with one.

## What Changes

- A passphrase-protected `ageKeyFile`, on either side of a plan, is unlocked once, before any source is read, the way every passphrase-encrypted identity file is: safix asks on the terminal.
  The unlocked identities stay in safix's memory for the run and are written to no file; both `age` and `sops` are offered them from there.
- With no controlling terminal the run is refused naming the identity, before anything is read.
- The receipt records the path the plan named.
- Plugin identities (`AGE-PLUGIN-…`) need no change: age and sops 3.13.3 run `age-plugin-<name>` from `PATH`; the reference says so and says the YubiKey and FIDO2 plugins are unobserved here.

## Impact

- `crates/safix-core/src/migrate/identity.rs` (new), `migrate.rs`.
- `docs/reference/migration-plan.md`, `docs/guides/migrating-from-sops-nix-and-agenix.md`, `crates/safix/src/usage.rs`.
- `crates/safix/tests/migrate_plan.rs`.
