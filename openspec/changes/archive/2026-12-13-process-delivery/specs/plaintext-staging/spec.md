## MODIFIED Requirements

### Requirement: Plaintext staged during a run lives in a private directory on a memory-backed filesystem

Any plaintext the runtime materializes transiently during a run SHALL be placed inside a directory created for that run with owner-only permissions, on a memory-backed filesystem, with owner-only permissions on every file in it.
A value the runtime decrypts and renders itself, without handing a path to any other program, SHALL NOT establish a staging root at all, and this requirement's enumeration SHALL name every path that does.

#### Scenario: The directory is private

- **WHEN** the staging root is created
- **THEN** its mode permits the owner only
- **AND** every file created inside it permits the owner only

#### Scenario: The staging root is per-run

- **WHEN** two runs stage plaintext
- **THEN** each has its own root
- **AND** neither can observe the other's

#### Scenario: Nothing plaintext is placed outside it

- **WHEN** the paths at which plaintext exists during a run are enumerated
- **THEN** every one is inside that run's staging root

#### Scenario: A destination the operator named on the command line is not staging

- **WHEN** a command writes plaintext to a location the operator supplied as its own argument, such as machine-provisioning's `--directory DIR`, or to the file the operator's own environment names for a format, such as the `$GITHUB_ENV` file `env --format gha` appends to
- **THEN** that location is the run's deliverable rather than its staging root, and this requirement does not apply to it
- **AND** the distinction is stated wherever such a destination is documented, so the memory-backed rule is never read as reaching a disk-resident output the operator asked for

#### Scenario: A value the runtime draws itself stages nothing

- **WHEN** the runtime decrypts an entry to show it — the preview a selection draws for the highlighted entry, or the value a read verb writes to the terminal
- **THEN** no staging root is established, no file is created, and the decrypted value exists only in the process's own memory between the decrypt and the write
- **AND** the reason is recorded: editing stages because an editor is a program that takes a path, and a rendering the runtime performs itself has no path to hand anyone

#### Scenario: A value delivered through the environment stages nothing

- **WHEN** `run` delivers every selected value as an environment variable
- **THEN** no staging root is established
- **AND** the reason is recorded: a staging root exists only for a program that takes a path

#### Scenario: The enumeration names every staging path

- **WHEN** the paths that establish a staging root are enumerated
- **THEN** they are generation, editing, the tarball a machine-provisioning transfer assembles before streaming it, and a file-shaped value `run` delivers to its child

#### Scenario: The enumeration is the whole list

- **WHEN** a new path that materializes plaintext is added to the runtime
- **THEN** it is either named in this requirement's enumeration or shown to stage nothing
- **AND** the reason is recorded: a plaintext-bearing path absent from the enumeration reads as an omission rather than as a decision

### Requirement: The staging root is removed on every exit path

The staging root and everything in it SHALL be overwritten and removed on normal return, on error, on panic, and on interruption, termination, hangup or quit by signal.

#### Scenario: The root is registered before it is created

- **WHEN** the staging root is established
- **THEN** it is registered for removal before it exists
- **AND** the reason is recorded: registering after creation opens exactly the window a signal arrives in

#### Scenario: Every exit path removes it

- **WHEN** a run ends by return, by error, by panic, by interruption, by termination, by hangup, or by quit
- **THEN** the staging root is overwritten and removed

#### Scenario: Quit does not dump core

- **WHEN** a run that holds plaintext receives `SIGQUIT`
- **THEN** it removes the staging root and exits 131 without writing a core image
- **AND** the reason is recorded: a core image of a process holding decrypted values is a plaintext file outside any staging root

#### Scenario: Whatever the editor or script left beside the file goes too

- **WHEN** a program the runtime invoked created additional files inside the staging root
- **THEN** those are removed with the root
- **AND** the removal is of the root rather than of the file the runtime itself created

#### Scenario: A read-only file is overwritten too

- **WHEN** the removal reaches a file whose mode denies its owner writing
- **THEN** the file's owner-write permission is restored, the file is overwritten, and then it is removed

## ADDED Requirements

### Requirement: A file delivered to a child is read-only to its owner

A file `run` stages for its child SHALL be created at mode `0400`, so the child can read it and cannot change the value it was handed.
Every other staged file keeps mode `0600`.

#### Scenario: The delivered file's mode

- **WHEN** `run` stages a file-shaped value
- **THEN** the file's mode is `0400`

### Requirement: A root left behind by a killed run is swept by a later one

When a run establishes a staging root, it SHALL first remove, from the same mount, every staging root that this user owns, whose name marks it as made by safix, and whose creating process no longer exists.
A root whose creating process exists, or whose liveness cannot be determined, SHALL be left alone.

#### Scenario: A root orphaned by SIGKILL is reclaimed

- **WHEN** a run holding a staging root was ended by `SIGKILL`, and a later run establishes a staging root on the same mount
- **THEN** the orphaned root is overwritten and removed before the later run stages anything

#### Scenario: A live run's root is untouched

- **WHEN** two runs hold staging roots at once
- **THEN** neither run's sweep removes the other's root

#### Scenario: The residual is stated

- **WHEN** the removal's effect is described
- **THEN** it states that a root left by a run killed with `SIGKILL` stays until a later run on the same mount, a logout clearing the per-user runtime directory, or a reboot
- **AND** it states that a child `run` started keeps running when safix is killed this way, and that the sweep can remove files that child still reads

### Requirement: The acknowledged disk-backed location exists on every platform

Under the acknowledgement and with no `SAFIX_STAGING_DIR`, the runtime SHALL stage into the first conventional candidate that exists and is a directory, then into the per-user temporary directory `TMPDIR` names, and SHALL refuse with `safix::staging_unusable` when none exists.

#### Scenario: darwin stages under its per-user temporary directory

- **WHEN** a run on darwin passes `--allow-disk-staging` with `SAFIX_STAGING_DIR` unset
- **THEN** the staging root is created under `TMPDIR`, mode `0700`, rather than refused because `/dev/shm` does not exist
