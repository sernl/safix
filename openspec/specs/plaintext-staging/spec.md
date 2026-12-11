# plaintext-staging Specification

## Purpose

Where plaintext is permitted to exist while a run is in progress, how the runtime establishes that the location is what it claims to be, what happens when it is not, what the removal achieves, and what it does not.

## Requirements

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

### Requirement: The memory-backed filesystem is verified at run time rather than assumed

On a platform where filesystem type is observable, the runtime SHALL confirm that the mount it is about to stage into is memory-backed, and SHALL NOT infer this from the path's name or from convention.

#### Scenario: The mount is interrogated

- **WHEN** the runtime selects a staging location
- **THEN** it asks the operating system what filesystem is mounted there
- **AND** it proceeds only if the answer is a memory-backed one

#### Scenario: A conventional path that is not what it appears is rejected

- **WHEN** the conventional shared-memory path has been remounted or replaced with a disk-backed filesystem
- **THEN** the runtime does not stage into it
- **AND** the reason this check exists is recorded: the common case is not what it is for

#### Scenario: There is no disk-backed fallback path

- **WHEN** the runtime cannot find a memory-backed mount
- **THEN** it does not fall back to any other temporary directory
- **AND** the reason is recorded: this fleet's conventional temporary directory is disk-backed, so a silent fallback would be the exact failure this rule prevents, under a code path that appears to have succeeded

### Requirement: Disk-backed staging happens only under an explicit acknowledgement

When no memory-backed filesystem is available the runtime SHALL refuse, and SHALL proceed only when the operator passes a flag whose name states what is being accepted.

#### Scenario: The default is refusal

- **WHEN** no memory-backed mount is available and no acknowledgement was given
- **THEN** the run is refused before any plaintext is produced
- **AND** the refusal states that staging would be disk-backed and names the flag

#### Scenario: The acknowledgement is named for what it accepts

- **WHEN** the flag is read in the command's usage
- **THEN** its name states that staging will be disk-backed
- **AND** it does not read as a convenience or a performance option

#### Scenario: Acknowledgement does not relax the rest

- **WHEN** a run proceeds under the acknowledgement
- **THEN** the directory is still owner-only, the files are still owner-only, and the removal still runs on every exit path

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

### Requirement: What the removal achieves is stated, including what it does not

The documentation of this behaviour SHALL state the residual exposures rather than describing the removal as complete.

#### Scenario: Swap is named

- **WHEN** the removal's effect is described
- **THEN** it states that overwriting a page in a memory-backed filesystem does not reach a copy of that page written to swap before the overwrite
- **AND** it states that closing that exposure is a host-level decision outside the runtime

#### Scenario: Same-user reachability is named

- **WHEN** the containment is compared against the pipe it replaces
- **THEN** it states that a directory readable by the owner is reachable by any process running as that owner for the duration of the run
- **AND** it does not describe the two as equivalent

#### Scenario: What a script or an editor does with a value is named

- **WHEN** the boundary of the runtime's responsibility is described
- **THEN** it states that a program handed a value may place it where the runtime does not look
- **AND** it names the concrete cases: a script redirecting an input elsewhere, and an editor configured to write undo history or backups outside the directory it was given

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

### Requirement: Every verb that stages plaintext takes the acknowledgement

Every verb that can reach a staging root SHALL accept the disk-backed acknowledgement, with the same meaning, the same refusal without it and the same help wording as the others.
A form of a verb that stages nothing SHALL refuse the acknowledgement rather than accept it silently.

#### Scenario: upload's remote write stages under the acknowledgement

- **WHEN** `safix upload <machine> --to <address> --identity <key>` would write and no memory-backed filesystem is available
- **THEN** without the acknowledgement it is refused with the disk-backed staging refusal before any session to the address is opened
- **AND** with the acknowledgement it stages the key on the disk-backed root, writes it, and leaves no staging root behind

#### Scenario: upload's directory form refuses the acknowledgement

- **WHEN** `safix upload <machine> --directory <dir>` is given the acknowledgement
- **THEN** it is refused as a usage error naming the form that takes it, and nothing is written
