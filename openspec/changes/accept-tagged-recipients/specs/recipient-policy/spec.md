## ADDED Requirements

### Requirement: A tagged recipient is a recovery recipient only

A tagged recipient SHALL be accepted as a recovery recipient and in an audience, and SHALL be refused as a person's or a machine's own recipient with `safix::hardware_recipient`.

#### Scenario: A tagged recipient is refused as a primary one

- **WHEN** `safix adduser carol <age1tag1…> --yes` runs
- **THEN** it is refused with `safix::hardware_recipient` and nothing is committed

### Requirement: A tagged recipient is written only in the stanza form that does not link files

A raw age file SHALL be written to a tagged recipient only by an age reporting 1.4.0 or later, and a SOPS file only by a sops reporting a release after 3.13.3; otherwise the write SHALL be refused with `safix::tag_recipient_needs_age` or `safix::tag_recipient_needs_sops` before any file changes.
No tool's version SHALL be asked when no recipient of the write is tagged.

#### Scenario: age 1.4.0 writes a raw age file to a tagged recipient

- **WHEN** a raw age file's audience names a tagged recipient and `safix set` writes it with age 1.4.0
- **THEN** the file carries a `p256tagv2` stanza and no `p256tag` one, and the tagged identity opens it

#### Scenario: An older age is refused

- **WHEN** the same write runs with age 1.3.2
- **THEN** it is refused with `safix::tag_recipient_needs_age` and no file is left

#### Scenario: sops 3.13.3 is refused and a later release is not

- **WHEN** a SOPS file's audience gains a tagged recipient and `safix fix --yes` runs with sops 3.13.3
- **THEN** it is refused with `safix::tag_recipient_needs_sops` and the file is unchanged
- **AND** when `SAFIX_SOPS` reports 3.14.0 the version is asked of it and that refusal is not given
