# store-hub Specification

## Purpose

How one engine converges every store target but clan, with safix as the hub, so a value mapped to several stores has one outcome in a run and a conflict between stores is reported before anything is written.

## Requirements

### Requirement: A store target is an adapter of one engine

Every sync target other than clan SHALL be converged by one engine that selects, reads, decides, writes and reports.
The target SHALL supply only its own answers: its word, what it can carry and on which channel, how it reads and writes one address, where its two-way memory lives, what it holds, and its own refusal words.

#### Scenario: Moving a target onto the engine changes nothing a user sees

- **WHEN** a declaration maps each safix entry to one store and `safix sync` runs
- **THEN** each mapping is decided, written and reported as it was before the engine existed, with the same outcome words and the same refusals

### Requirement: An adapter never carries a value in an argument vector and never logs in

A value and a field read from another entry SHALL travel only standard input, a pipe, or a channel the tool documents as readable by the same account alone, and never an argument vector.
safix SHALL NOT authenticate to a store on the operator's behalf, and SHALL refuse a run before any mapping is read when the store's required authentication state is absent.

#### Scenario: A store whose session is absent

- **WHEN** a store target's required session or token is absent and `safix sync` runs
- **THEN** the run refuses before safix's side of any mapping is decrypted, naming the store and the state it needs

### Requirement: One run judges every mapping of an entry together

`safix sync` SHALL group the mappings it selected by safix entry and reconcile each group before writing anything for it.
A store that changed since its mapping's last agreement, and a store a pulling mapping names that differs from safix, SHALL be a mover.
With one mover value, safix SHALL take it once and every other mapping of the entry SHALL converge to it in the same run.

#### Scenario: One store changed and the others follow in the same run

- **WHEN** an entry is mapped two-way to KeePassXC, Bitwarden and 1Password, all three agreed at the last run, and the value is changed in Bitwarden alone
- **THEN** one `safix sync` writes Bitwarden's value into safix with one commit and into KeePassXC and 1Password
- **AND** a second `safix sync` straight after writes nothing

### Requirement: Movers that disagree are a conflict for the whole entry

With movers holding different values, nothing SHALL be written for the entry and every mapping of it SHALL be reported as a conflict naming the mappings that moved.

#### Scenario: Two stores changed differently and nothing is written

- **WHEN** the same entry's value is changed in KeePassXC to one value and in Bitwarden to another before a run
- **THEN** `safix sync` writes nothing to safix, KeePassXC, Bitwarden or 1Password for that entry
- **AND** each of the three mappings is reported as a conflict naming the KeePassXC and Bitwarden mappings as the ones that moved
- **AND** the run exits 1

#### Scenario: Two stores changed to the same value

- **WHEN** KeePassXC and Bitwarden are both changed to the same new value
- **THEN** safix takes that value once and 1Password is written with it

#### Scenario: A store that could not be read withholds the pull

- **WHEN** one mapping of an entry cannot be read and another mapping's store moved
- **THEN** safix is not written for that entry and the mappings that would have taken the moved value are reported as not judged, naming the unread mapping

### Requirement: audit reports every multiply-mapped entry in one table

`safix audit` SHALL report, beside the per-target findings, one row for each safix entry that more than one selected mapping names, with one cell per mapping saying whether that store agrees with safix, differs, holds nothing, or could not be read, and SHALL write nothing.

#### Scenario: Drift across three stores in one table

- **WHEN** an entry is mapped to KeePassXC, Bitwarden and 1Password and only Bitwarden differs
- **THEN** `safix audit` prints one row for the entry with KeePassXC and 1Password agreeing and Bitwarden differing, and no value
- **AND** `safix audit --json` carries the same row in its `audit/1` document

### Requirement: A mirror declares many mappings at once

`flake.safix.mirrors.<name>` SHALL select entries by owner, by a group of people, by name globs and by delivery scopes, and SHALL expand into one mapping per selected entry and per declared store target, with the id `<name>.<user>.<entry>` and `{user}` and `{name}` substituted in the far side's strings.
An expanded mapping SHALL be typed and judged exactly as a hand-written one, so the hub across stores and every target rule govern it.

#### Scenario: A new entry is mirrored without a new mapping

- **WHEN** a mirror selects alice's entries matching `api-*` into pass at `{user}/{name}`, and alice is given a new entry `api-key`
- **THEN** the projection carries a pass mapping `<mirror>.alice.api-key` at `alice/api-key` with the target's default fields, and no mapping was written by hand

### Requirement: A mirror's scopes narrow its owners' stored entries

A mirror with `scopes` SHALL select only entries that at least one named scope lists, that a covered user holds a stored placement of, and whose names match its globs.
A scoped entry no covered user holds a stored placement of SHALL yield no mapping, and a mirror in `flake.safix.mirrors` and one in `[mirrors]` SHALL select alike.

#### Scenario: A scope lists another user's entry and a composed one

- **WHEN** a mirror covers alice and names a scope listing alice's `token`, bob's `foreign` and a composed `endpoint`
- **THEN** the projection carries the mapping `<mirror>.alice.token` and none for `foreign` or `endpoint`

#### Scenario: A scope nobody declared

- **WHEN** a mirror names a scope neither `flake.safix.delivery.scopes` nor `[scopes]` declares
- **THEN** both resolvers refuse it, naming the mirror and the scope

### Requirement: An expansion that maps one store item twice is refused at evaluation

Evaluation SHALL refuse a mirror whose expansion has an id a hand-written mapping already has, or whose expanded mappings break a target rule together with the hand-written ones, naming the mirror and the rule.
It SHALL refuse a mirror naming an undeclared user, group or scope, one that covers nobody, and one that names no target.

#### Scenario: A mirror onto an address a hand-written mapping already names

- **WHEN** a hand-written pass mapping names `alice/api-token` and a mirror expands alice's `api-token` to the same path
- **THEN** evaluating the projection fails, naming the mirror and both mappings, and no mapping set is produced

#### Scenario: A mirror pulling onto a generated entry

- **WHEN** a mirror's leg is `two-way` and its glob selects an entry a generator produces
- **THEN** evaluating the projection fails, naming the expanded mapping as a second producer

### Requirement: No store holds or receives an unstored entry

Both resolvers SHALL refuse a mapping of any target and a mirror's `names` item that names an entry declared `stored = false`, saying that the entry is not stored.
A mirror's glob or scope that selects one SHALL pass over it.

#### Scenario: A mapping names it

- **WHEN** a mapping's `safix.name` is `otp`, declared `stored = false`
- **THEN** resolution is refused, saying it is declared `stored = false`

#### Scenario: A glob selects it

- **WHEN** a mirror's `names` is `["*"]` and a user holds `token` beside the unstored `otp`
- **THEN** the mirror expands to a mapping of `token` alone

### Requirement: A store is read for a delivery only where absence is certain

An adapter SHALL be named by an entry's `fallback` only when its "no such item" cannot also mean that the item is there and withheld from this account.
Where a client reports as absent what it could not look at, or answers with one of several items, the adapter SHALL refuse a delivery's read of that address.
The reference SHALL list every target, whether it may be named, and why not.

#### Scenario: An unreadable directory of a pass store

- **WHEN** a delivery reads an entry whose directory the account cannot read
- **THEN** the read is refused naming the path, rather than taken as absent

#### Scenario: An AWS secret without a current version

- **WHEN** the secret exists and has no version under `AWSCURRENT`
- **THEN** the read is refused, rather than taken as absent from the service's `ResourceNotFoundException`

#### Scenario: sync is unchanged

- **WHEN** `safix sync` reads the same address
- **THEN** its outcome is what it was

### Requirement: An unused new target changes no projection

`flake.safix.lib.stores` SHALL leave out `cloudflare-worker` and `vercel` while no mapping, hand-written or expanded from a mirror, names them, under a flake and under a declaration file alike.

#### Scenario: A repository that maps nothing to them

- **WHEN** a repository declares no mapping of either target
- **THEN** its `stores` projection has neither word and is otherwise what it was

### Requirement: A store can take back a write it cannot confirm

After a store's last write of a run the engine SHALL ask its adapter once which of the run's writes the store does not hold as asked, and SHALL report each of those as refused with the adapter's reason instead of as written.
A store that names none SHALL be reported as before.

#### Scenario: A store finds that a write did not hold

- **WHEN** an adapter names a mapping's write as unconfirmed after the last write
- **THEN** the mapping is reported as refused with that reason and the run fails

#### Scenario: A repository that declares no such store

- **WHEN** `safix sync` runs over stores that confirm each write by itself
- **THEN** its report is what it was before the engine asked

### Requirement: A store may take the pushes of a run together

Where a store says that pushes of a run belong together, the run SHALL hand them to it at once, after every pull, and SHALL report the outcome the store gives for each mapping.
A store that says nothing SHALL be given each push by itself.

#### Scenario: One of several is refused

- **WHEN** a store takes three pushes together and refuses the second
- **THEN** the first and the third are reported as updated and the second as refused
