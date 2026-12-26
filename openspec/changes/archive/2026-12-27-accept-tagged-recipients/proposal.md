# Proposal

## Why

A tagged recipient (`age1tag1…`, `age1tagpq1…`) is a P-256 key a device holds, encrypted to by age itself; age-plugin-tpm and age-plugin-se print one by default.
safix refused them by shape.
Accepting them is not only a parser change, because the stanza an age before 1.4.0 writes for one, `p256tag`, carries a tag derived from a hash of the recipient truncated to 32 bits; upstream says in `tag/tag.go` (age at 27282b6) that this "allows linking files encrypted to the same recipient", and the link takes only a search over those 32 bits.
age 1.4.0 writes `p256tagv2`, which does not link files, and only some plugin releases open it.

## What Changes

- Tagged recipients are accepted as recovery recipients and in audiences, and are never anyone's primary recipient (`safix::hardware_recipient`).
- A raw age file is written to a tagged recipient only when the age safix runs reports 1.4.0 or later; otherwise `safix::tag_recipient_needs_age`, before anything is written.
- A SOPS file is written or re-wrapped to a tagged recipient only when the sops safix runs reports a release after 3.13.3, which parses tagged recipients itself; otherwise `safix::tag_recipient_needs_sops`, before anything is written, from `set`, the other writes and `fix`.
- `safix enroll --plugin` refuses a tagged key whose plugin release on `PATH` cannot open `p256tagv2` with `safix::tag_recipient_plugin_unsupported`, before anything is appended, declared or re-wrapped, naming the release that reads it where one exists (age-plugin-se 0.3.0) and the plugin's own recipient type otherwise.

## Impact

- `crates/safix-core/src/recipient.rs`, `ciphertext.rs`, `fix.rs`, `enroll/plugin.rs`, `error/{mod,code,prose}.rs`.
- `crates/safix/tests/recipient_kinds.rs`, `crates/safix/tests/harness/mod.rs`.
- `docs/guides/hardware-keys.md`, `docs/reference/refusals.md`, `docs/reference/cli/people-and-identities.md`.
