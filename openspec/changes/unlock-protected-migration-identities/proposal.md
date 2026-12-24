# Proposal

## Why

agenix-rekey's master identities are often passphrase-protected age files.
`safix migrate` handed such a file to `age` once per raw age source, so the passphrase was asked for once per file, and `sops` cannot read a passphrase-protected identity file at all, so a SOPS source or destination could not be opened with one.

## What Changes

- A passphrase-protected `ageKeyFile`, on either side of a plan, is opened once by `age --decrypt` before any source is read; age asks on the controlling terminal.
  The unlocked identities are held for the run in safix's memory-backed staging, mode `0600`, and overwritten and removed when the run ends; both `age` and `sops` read through them.
- With no controlling terminal the run is refused naming the identity, before anything is read.
- `migrate` takes no `--allow-disk-staging`, so where no memory-backed mount exists such an identity is refused rather than unlocked onto a disk.
- The receipt records the path the plan named.
- Plugin identities (`AGE-PLUGIN-…`) need no change: age and sops 3.13.3 run `age-plugin-<name>` from `PATH`; the reference says so and says the YubiKey and FIDO2 plugins are unobserved here.
- The threat model's staging section names the unlocked identity as a staged plaintext.

## Impact

- `crates/safix-core/src/migrate/identity.rs` (new), `migrate.rs`.
- `docs/reference/migration-plan.md`, `docs/concepts/threat-model.md`, `docs/guides/migrating-from-sops-nix-and-agenix.md`, `crates/safix/src/usage.rs`.
- `crates/safix/tests/migrate_plan.rs`.
