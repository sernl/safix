## ADDED Requirements

### Requirement: check reports an encrypted file no placement names

`check` SHALL report, as the failing finding `safix::check::stranded_value`, every file under the encrypted root, and under a vault the declaration-root tree a migration empties, that a ciphertext format claims and no placement names.
The finding SHALL name the file, what it holds, and every reader its metadata names who is outside the current audience of something it holds: a declared subject by name, any other by key.
Nothing SHALL be decrypted.

#### Scenario: A narrowed shared entry strands its old file

- **WHEN** an entry alice and bob held in a file holding nothing else is narrowed to alice, under a flake or under `safix.toml`
- **THEN** `check` exits non-zero with one `safix::check::stranded_value` finding naming the old file, the entry, and bob as able to open it outside the entry's current audience

#### Scenario: A removed user is named by their key

- **WHEN** the user who could open the old file is removed from the declarations altogether
- **THEN** the finding lists that user's key among the readers answering to no declared subject

#### Scenario: A file no entry answers to has everyone beyond

- **WHEN** a stranded file holds a key no declared entry answers to, or is plaintext with no recipient metadata
- **THEN** everyone its metadata names is listed beyond the audience, and plaintext is listed as carrying no recipient metadata

### Requirement: A stranded file's remedy is honest and fix leaves the file alone

The remedy for a stranded file SHALL state that removing it keeps later checkouts from carrying it and does not take it out of git history.
It SHALL name `safix set` or `safix generate --regenerate` for each declared entry the file holds an earlier value of, before `git rm` of the file.
`fix` SHALL neither re-wrap nor remove such a file, whether or not its value matches the one now placed.

#### Scenario: The remedy mints first and removes second

- **WHEN** `check` reports a stranded file holding an earlier value of alice's entry that bob can open
- **THEN** its remedy names `safix set alice <entry>`, states that git history still holds the file, and names `git rm -- <file>`

#### Scenario: An old file is reported and left in place whatever its value

- **WHEN** the entry's new file holds a different value from the old file, or the identical one
- **THEN** `check` reports the old file the same way
- **AND** `fix --yes` leaves its bytes unchanged

### Requirement: Files the layout puts outside placements are not stranded

`check` SHALL NOT report as stranded anything under the plaintext-output and generator-record roots, a file named through `extraGovernedFiles`, the vault's own files outside its ciphertext bucket, a readable twin a vault migration has not moved yet, a name no ciphertext format claims, a symbolic link, or anything under `.git`.

#### Scenario: Files the layout places outside placements are left alone

- **WHEN** the tree holds the files placements name, a file named through `extraGovernedFiles`, records and public outputs, the policy, a note and a `.gitkeep` beside the ciphertext, a symbolic link, a `.git` directory, and, under a vault, the vault's own files and a readable twin awaiting relocation
- **THEN** no `safix::check::stranded_value` finding is reported for any of them

### Requirement: A storage root behind a link or inside .git is reported and not walked

Before any read under a storage root, `check` SHALL examine the components of each root, and of each directory a placement names a file in, without following any link.
When a component is a symbolic link or is named `.git`, `check` SHALL report the failing finding `safix::check::storage_root_unwalkable` naming it, SHALL read no stored value, and SHALL NOT refuse over a file beyond it.

#### Scenario: A linked or .git storage root is reported and not followed

- **WHEN** the storage root, or an ancestor of it, is a symbolic link to a directory outside the repository holding unreadable bytes at a declared placement, or a placement names a file inside `.git`
- **THEN** `check` exits non-zero with a `safix::check::storage_root_unwalkable` finding naming the offending component
- **AND** it refuses nothing, reads nothing beyond that component, and reports no stranded file from outside the repository

## MODIFIED Requirements

### Requirement: check explains what each entry resolved to

`safix check --explain [<user>]` SHALL print, after the findings, one line per held entry naming its holder and name, whether a value is present, and whether a generator can mint it.
The line SHALL also say whether its definition has drifted, whether it is derived from a dependency written since, whether an earlier value of it is stranded in a file no placement names, and whether its rotation deadline has passed.

#### Scenario: The account matches the findings

- **WHEN** `check --explain` runs over a tree where one entry is valueless and has a generator, and another is past its rotation deadline
- **THEN** the first entry's line reads valueless with a generator available, the second reads present and due
- **AND** the findings above name the same two entries

#### Scenario: A shared entry is explained for every carrier

- **WHEN** a shared entry carried by two people is past its deadline
- **THEN** the report holds one rotation finding, and the account marks the entry due on both carriers' lines

#### Scenario: Explaining changes neither the findings nor the exit status

- **WHEN** `check` and `check --explain` run over the same tree
- **THEN** both print the same findings and exit with the same status

#### Scenario: A stranded earlier value is explained on every carrier

- **WHEN** a file no placement names holds an earlier value of an entry two people carry
- **THEN** the account names that file on both carriers' lines, and `check --json` carries it as the entry's `strandedIn`
