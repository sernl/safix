# Tasks

## 1. The record

- [x] 1.1 Write and read `safix-sync-v2`, read `safix-sync-v1`, and refuse anything else, in one module.
- [x] 1.2 Judge a two-way mapping by checking each side against the record, and report a record that does not read as not judged.

## 2. Verification

- [ ] 2.1 Verify `cargo test -p safix-core --locked --lib agreement`.
- [ ] 2.2 Verify `cargo test -p safix --locked --test agreement_record`, which makes each claim on KeePassXC, `pass`, Bitwarden, 1Password, LastPass and the Secret Service.

## 3. Documentation

- [x] 3.1 State what the record holds and whom it helps in the guides, the reference and the threat model.
