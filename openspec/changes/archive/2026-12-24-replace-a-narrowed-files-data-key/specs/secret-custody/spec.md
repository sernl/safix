## ADDED Requirements

### Requirement: fix gives a file a recipient left a new data key

`fix` SHALL re-encrypt every value of a SOPS file whose re-wrap removed a recipient under a newly drawn data key, in the same run as the re-wrap.
It SHALL keep the data key of a file whose re-wrap removed no recipient.

#### Scenario: fix replaces the data key at the narrowing

- **WHEN** carol is taken out of a shared file's audience and `safix fix --yes` runs
- **THEN** the file no longer names carol
- **AND** no data key carol could unwrap from an earlier commit decrypts any of the file's current values
- **AND** a value written into the file afterwards with `sops set` directly is out of her reach the same way

#### Scenario: A file nobody left keeps its data key

- **WHEN** `safix fix --yes` runs over a file whose recipients already match its audience
- **THEN** no value's ciphertext in the file changes

### Requirement: A new value is written under a new data key

Every write of a new value into an existing SOPS file SHALL leave the file under a data key drawn by that write, whether or not anything records that the file was ever narrowed.
A write that leaves the file's values unchanged SHALL NOT change the file.

#### Scenario: A write reaches a file narrowed before this

- **WHEN** carol was taken out of a shared file with a bare `sops updatekeys`, as `safix fix` did up to 0.6.0, and a new value is then written with `safix set`, `safix generate --regenerate` or `safix rotate`
- **THEN** no data key carol could unwrap from an earlier commit decrypts the new value

#### Scenario: The other values of the file keep their values

- **WHEN** `safix set` writes a new value into an existing file holding other values
- **THEN** every other value decrypts as it did, under ciphertext that has changed
- **AND** setting the value the file already holds leaves the file byte-identical and commits nothing
