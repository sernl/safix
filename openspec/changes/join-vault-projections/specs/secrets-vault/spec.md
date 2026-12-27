# secrets-vault Specification Delta

## ADDED Requirements

### Requirement: Every projection names a vault document the same way

With a vault declared, `placements`, `audiences` and `governedFiles` SHALL name each ciphertext document by the one opaque name it has at the vault root.
Every document a placement names SHALL have an entry in `audiences`, holding the recipients its data key is wrapped for.
With no vault declared, no projection SHALL differ from what it is without this requirement.

#### Scenario: A value is written into a vault

- **WHEN** a vault is declared and `safix set`, `safix generate`, `safix rotate` or a `safix migrate` plan into declared entries writes a value
- **THEN** the document is wrapped to the audience the declarations give the entry, and committed at the vault root

#### Scenario: A recipient changes under a vault

- **WHEN** a person's recipients change and a vault document is still wrapped to the previous ones
- **THEN** `safix check` reports `safix::check::recipient_drift` for that document's opaque name
- **AND** `safix set` into it refuses with `safix::recipient_drift`
- **AND** `safix fix` re-wraps it to the declared audience, after which `check` reports no drift

#### Scenario: A key is enrolled under a vault

- **WHEN** `safix enroll` adds a recipient to a person whose documents are in a vault
- **THEN** those documents are re-wrapped to it, the vault commit lands before the declaration commit, and the proof opens one of them with the enrolled key alone

#### Scenario: An existing vault is read unchanged

- **WHEN** a vault written by an earlier release is used
- **THEN** no document, key, public output or record in it is renamed or has to be moved

### Requirement: A shared copy left in another vault document is attributed

`safix check` SHALL report a copy of a shared entry left in a vault document other than the one its audience reads as it reports one without a vault, naming the entry, the document, the key there, and who outside the audience can open it.

#### Scenario: A carrier is dropped from a shared entry

- **WHEN** a person stops carrying a shared entry and the document the entry leaves is still governed
- **THEN** `safix check` reports `safix::check::shared_stray_revocation` naming the entry and that person
- **AND** the copy is not also reported as `safix::check::unclaimed_value`

### Requirement: A name with no value does not stop a move into or out of a vault

`safix fix` and `safix fix --vault-rollback` SHALL move the values a document holds, and SHALL leave out a declared name for which the document has no key.
A key that is present and does not decrypt SHALL still refuse the move.

#### Scenario: A declared entry was never set

- **WHEN** a readable-layout document holds two of the three names declared in it and a vault is adopted
- **THEN** `safix fix` moves the two values and removes the readable document
- **AND** `safix set` writes the third into the vault's document afterwards
