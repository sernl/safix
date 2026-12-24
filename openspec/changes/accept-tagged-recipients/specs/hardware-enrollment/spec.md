## ADDED Requirements

### Requirement: A tagged plugin key is enrolled only where its plugin opens what safix writes

`safix enroll --plugin` SHALL refuse a key whose recipient is tagged with `safix::tag_recipient_plugin_unsupported` when the plugin release on `PATH` is not known to decrypt `p256tagv2` stanzas, before anything is appended, declared, re-wrapped or committed.

#### Scenario: A tagged TPM key is refused

- **WHEN** `safix enroll alice --plugin tpm --identity <file>` names an identity whose recipient is `age1tag1…`, with age-plugin-tpm 1.0.1 on `PATH`
- **THEN** it is refused with `safix::tag_recipient_plugin_unsupported`, the message names `--tpm-recipient`, and the head commit, the declaration and the identity file are unchanged
