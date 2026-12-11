## ADDED Requirements

### Requirement: No verb reads or writes a stored path through a link or inside .git

Every path safix reads or writes under the repository root or the vault root SHALL be walked from that root without following a symbolic link.
The walk SHALL refuse with `safix::storage_path_unwalkable`, naming the root, the path and the component, when an existing component is a symbolic link, the last one included, or when any component is named `.git` or is empty, `.` or `..`.
A component that does not exist yet SHALL pass, and the names below it SHALL still be judged.

#### Scenario: A read through a link is refused

- **WHEN** a decryptable document for the entry lies beyond a linked ancestor or a linked root, and `get` or `run` asks for the entry
- **THEN** the run exits non-zero with `safix::storage_path_unwalkable`, prints no value, and starts no command

#### Scenario: A placement inside .git is refused

- **WHEN** an entry is placed at `.git/safix/secrets.yaml`
- **THEN** `set`, `generate`, `fix`, `import`, `get` and `run` for it exit non-zero with `safix::storage_path_unwalkable`, and nothing under `.git` changes

#### Scenario: A vault's storage behind a link is refused

- **WHEN** a vault is declared and the vault's `secrets` or `secrets/safix` is a link out of it, or an entry is placed inside the vault's `.git`
- **THEN** `set` and `get` for the entry refuse with `safix::storage_path_unwalkable` and leave the vault and the outside directory unchanged

#### Scenario: A repository without links is unaffected

- **WHEN** every component on the way to every stored path is a plain directory or file
- **THEN** every verb behaves as before

### Requirement: A writer refuses before anything is minted, encrypted or written

A verb that writes SHALL walk every path the declarations name under either root, and the recipient policy, before any subprocess runs and before any staging root is created.

#### Scenario: A write through a linked ancestor is refused before anything is written

- **WHEN** `secrets` is a symbolic link to a directory outside the repository and `set`, `generate`, `fix` or `import` is run for an entry stored under it
- **THEN** the run exits non-zero with `safix::storage_path_unwalkable`, the directory outside the repository is byte for byte as it was, no staging root and no write candidate remains, and no value appears in the output

#### Scenario: A linked storage root is refused

- **WHEN** `secrets/safix`, the encrypted root itself, is such a link
- **THEN** the same verbs refuse the same way and leave the outside directory unchanged

### Requirement: check reports what the other verbs refuse, and a linked declaration file is not read

`check` SHALL report the paths the other verbs refuse as `safix::check::storage_root_unwalkable` rather than refuse, using the same walk.
A `safix.toml` at the repository root that is a symbolic link SHALL be refused with `safix::storage_path_unwalkable` before it is read.

#### Scenario: check reports a linked root

- **WHEN** `secrets/safix` is a symbolic link out of the repository and `check` runs
- **THEN** it fails with a `safix::check::storage_root_unwalkable` finding naming `secrets/safix`, refuses nothing, and reads nothing beyond the link

#### Scenario: A linked declaration file is not read

- **WHEN** `safix.toml` at the repository root is a symbolic link to a file outside the repository
- **THEN** any verb refuses with `safix::storage_path_unwalkable` and nothing the outside file holds appears in the output
