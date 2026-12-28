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

### Requirement: A move drops no value

`safix fix` and `safix fix --vault-rollback` SHALL refuse with `safix::vault_relocation_unclaimed`, before writing anything, when a document they would move holds a value under a key no declaration claims, naming every such document and key and no value.

#### Scenario: A leftover value sits in a readable document

- **WHEN** a readable-layout document holds a value no declaration claims and a vault is adopted
- **THEN** `safix fix` refuses naming the document and the key
- **AND** no document moves, and the policy is not rewritten

### Requirement: A move into a document that exists finishes or names what differs

Where a move's destination already exists, `safix fix`, in either direction, SHALL write into it the values it lacks and SHALL remove the source once every value in it is at the destination.
When a name's two values, or the two copies of a public output or definition record, differ, the run SHALL refuse with `safix::vault_relocation_conflict` before writing anything, naming both places of every such pair and no value.

#### Scenario: Both sides hold a stamp record

- **WHEN** the two values agree and each side has a stamp record
- **THEN** the destination's keeps the earlier creation and the later update

#### Scenario: A value was set in the vault before the move

- **WHEN** a vault is declared, `safix set` writes one entry into it, and `safix fix` runs while the person's readable document still holds others
- **THEN** the vault's document holds all of them and the readable one is gone
- **AND** `safix check` reports no pending move

#### Scenario: The two sides disagree

- **WHEN** one entry holds one value in the readable document and another in the vault's
- **THEN** `safix fix` refuses naming both, and neither document nor the policy changes

### Requirement: A naming key is rotated by leaving the vault and entering it again

With no commit in between, `safix fix --vault-rollback` under the old key followed by `safix fix` under a new one SHALL leave every value, public output and record in the vault under the new key's names, no document, public output or record under an old name, and none at the declaration root.

#### Scenario: The key is rotated

- **WHEN** the rollback runs under the old key, the declaration's key is replaced, `safix fix` runs, and both repositories are committed
- **THEN** every entry reads as it did, `safix check` reports no drift, and no file in the vault keeps its name
- **AND** no readable document name is in the declaring repository's new commit

### Requirement: A name with no value does not stop a move into or out of a vault

`safix fix` and `safix fix --vault-rollback` SHALL move the values a document holds, and SHALL leave out a declared name for which the document has no key.
A key that is present and does not decrypt SHALL still refuse the move.

#### Scenario: A declared entry was never set

- **WHEN** a readable-layout document holds two of the three names declared in it and a vault is adopted
- **THEN** `safix fix` moves the two values and removes the readable document
- **AND** `safix set` writes the third into the vault's document afterwards
