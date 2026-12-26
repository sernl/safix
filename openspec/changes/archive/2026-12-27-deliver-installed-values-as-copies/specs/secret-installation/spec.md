## ADDED Requirements

### Requirement: An entry may be delivered as a copy

An entry or template declaring `delivery = "copy"` SHALL be installed as a regular file at its path, holding the value, with its declared mode, owner and group, replaced by a rename so that a reader sees the old file or the new one.
A copy SHALL be placed at `<secretsMountPoint>/copy/<name>` or on a filesystem no weaker than the store, and any other placement SHALL be refused before anything is decrypted.
The installation SHALL NOT replace a file at a copy's path that it did not place there.

#### Scenario: A copy is a regular file replaced whole

- **WHEN** an entry delivered as a copy is installed twice
- **THEN** its path is a regular file holding the value at its declared mode
- **AND** the second installation replaces it with a new file rather than rewriting it in place

#### Scenario: A foreign file is never replaced

- **WHEN** a file the installation did not place exists at a copy's path
- **THEN** the installation refuses naming the path, and the file is unchanged

#### Scenario: A copy on a disk filesystem is refused

- **WHEN** a system-scope copy names a path on a filesystem that is neither ramfs nor tmpfs mounted `noswap`
- **THEN** the installation refuses with `safix::install_copy_destination_unsafe` before decrypting anything

### Requirement: A stale copy is deleted after publication

The store SHALL record the paths of the copies it placed, and no value.
After a new generation is published, the installation SHALL delete every recorded copy whose entry is no longer installed as a copy, except a path some entry now links, and SHALL keep in the record a copy it could not delete.

#### Scenario: An entry removed takes its copy

- **WHEN** an entry delivered as a copy is removed from the manifest and the next installation runs
- **THEN** the copy no longer exists and the record no longer lists it

#### Scenario: A copy that becomes a link stays a link

- **WHEN** an entry delivered as a copy is changed to a link at the same path
- **THEN** the path is a link into the current generation, and later installations leave it
