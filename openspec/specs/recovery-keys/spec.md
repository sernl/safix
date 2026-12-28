# recovery-keys Specification

## Purpose

How a key kept away from everyday use opens the entries that name it and no other, what the declarations refuse of it, and how every report says what it can open.

## Requirements

### Requirement: A recovery key opens the entries that name it and nothing else

`flake.safix.recoveryKeys.<name>` and `[recovery_keys.<name>]` SHALL declare a recipient and a required note, and an entry's `recoverableBy` (`recoverable_by`) SHALL name the keys that open it.
A named key SHALL be an unmarked element of the entry's audience, on a shared entry for every carrier, and SHALL reach no file of an entry that does not name it.
A key SHALL hold no entry, be installed nowhere, and never be the only element of an audience.

#### Scenario: The key's identity alone opens one of two entries

- **WHEN** alice holds two entries, one of which names `offsite`, and each is read with `offsite`'s identity and no other
- **THEN** the entry that names it decrypts, the other is refused, and the two are in two files under two rules

#### Scenario: A profile adds and clears a key without restating custody

- **WHEN** an entry of the `default` profile names no key, and `production` declares it with `recoverable_by = ["offsite"]` alone
- **THEN** the production value is held by the same person and opened by `offsite`, and `recoverable_by = []` clears an inherited key the same way

### Requirement: Declaring a recovery key nothing names changes nothing

A repository with a declared recovery key that no entry names SHALL derive the same placements, audiences and policy as without it, and a repository that declares none SHALL project and print what it did before recovery keys existed.

#### Scenario: An unnamed key is a note

- **WHEN** `offsite` is declared, no entry names it, and `safix check` runs over a converged tree
- **THEN** it reports `safix::check::recovery_key_unused` as a note and exits zero, and `.sops.yaml` does not mention the key

### Requirement: A misused recovery key is refused by both resolvers

Both resolvers SHALL refuse an entry naming an undeclared key or one key twice, a key whose name a person, machine, service, group or organization has, a key whose recipient any of them or another recovery key declares, a recipient that is malformed or of an undeclared plugin, a missing or empty note, a key granted to, put in a group or named as a holder, and a key named on a derived value or a public output.

#### Scenario: A recovery key with a person's recipient

- **WHEN** `offsite` declares the recipient bob declares
- **THEN** resolution is refused, naming both declarations and asking for a key of its own

#### Scenario: A grant to a recovery key

- **WHEN** `sharedWith` or `shared_with` names `offsite`
- **THEN** resolution is refused, saying that the entry names the key in `recoverableBy` instead

### Requirement: One recovery key does not cross a silo set

Naming one recovery key from entries whose audiences reach two groups of one silo set SHALL be refused, naming the key, both entries, both groups and the remedy of one key per side.

#### Scenario: Two entries on two sides

- **WHEN** a staff entry and a contractors entry both name `offsite`, and `staff` and `contractors` are in one silo set
- **THEN** resolution is refused naming both entries, and with a second key named on one side it resolves

### Requirement: Every report names what a recovery key can open

Where a recovery key is declared, `safix check` and `safix fix` SHALL end by listing each key, its note and every entry it opens, and `safix audit` SHALL list each key an entry names with those entries.
`check --json` and `audit --json` SHALL carry the same as `recoveryKeys`, and an entry of `check --json` and `list --json` SHALL carry the keys it names as `recoverableBy`.

#### Scenario: The report lists the entries

- **WHEN** `offsite` is named by one of alice's two entries and `safix check` runs
- **THEN** the report ends with `offsite`, its note and that entry, and not the other

### Requirement: check names the value a changed recovery key left behind

When an entry's recovery keys changed and a value of it is still in the file of its earlier audience, `safix check` SHALL report `safix::check::recovery_audience_changed` as a note naming both files and the keys added and removed.
`safix fix` SHALL move no value between audiences.

#### Scenario: fix leaves the old file alone

- **WHEN** alice's entry gains `offsite` and `safix fix` runs
- **THEN** the old file is unchanged, the new one holds no value, and `check` names both

### Requirement: The commands check prints finish the move

Where a recovery key was only added, the note SHALL print a command that carries the value to the new file on a pipe.
Where one was removed, it SHALL ask for a new value and say that the key still opens the old one.
In both cases it SHALL then print the command that clears the old file.

#### Scenario: Added and carried over

- **WHEN** alice's entry gains `offsite` and the two commands `check` prints are run as printed
- **THEN** the value is in the new file, opens with `offsite`'s identity alone, was in no file in the clear, and `check` passes

#### Scenario: Removed

- **WHEN** the entry then drops `offsite`
- **THEN** `check` says `offsite` still opens the old file in every commit that holds it and prints `safix set` rather than a command carrying the value over

### Requirement: Replacing a recovery key's recipient shuts the old one out

When a recovery key's recipient changes in place, `safix check` SHALL report `safix::check::recovery_key_pending` for each file the new one cannot open yet, and `safix fix` SHALL re-wrap those files under a new data key.

#### Scenario: The old identity after fix

- **WHEN** `offsite`'s recipient is replaced and `safix fix` runs
- **THEN** the new identity opens the file, the old one does not, and the file's values have new ciphertext
