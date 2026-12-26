# Tasks

## 1. Writes

- [x] 1.1 Refuse a raw age write to a tagged recipient by an age before 1.4.0 with `safix::tag_recipient_needs_age`, and a SOPS write or re-wrap by a sops of 3.13.3 or earlier with `safix::tag_recipient_needs_sops`, before anything is written, asking no version when no recipient is tagged.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds -- a_raw_age_file a_sops_file`, under age 1.4.0 and under age 1.3.2.
  Done: under 1.4.0 the raw age file carries `p256tagv2` and no `p256tag` and opens with `age -d -j tagtest`; under 1.3.2 the write is refused and no file is left; sops 3.13.3 is refused by `fix` with the file unchanged, and a stand-in sops reporting 3.14.0 is asked its version and lifts the refusal.

## 2. Enrollment

- [x] 2.1 Refuse a tagged plugin key with `safix::tag_recipient_plugin_unsupported` when the plugin release on `PATH` is not known to open `p256tagv2`.
  Verify `cargo test -j 3 -p safix --locked --test recipient_kinds tpm::a_tagged_tpm_key`, with age-plugin-tpm 1.0.1 on `PATH`.
  Done: passed; the head commit, alice's declaration and the identity file were unchanged.

## 3. Documentation

- [x] 3.1 State in the hardware-keys guide why tagged recipients are written only as `p256tagv2`, citing `tag/tag.go` at age 27282b6, where the legacy tag is derived from a 32-bit truncated hash of the recipient, so linking files takes a search over those 32 bits; and give each refusal a row in `refusals.md`.
- [x] 3.2 Verify `openspec validate accept-tagged-recipients --strict`.
