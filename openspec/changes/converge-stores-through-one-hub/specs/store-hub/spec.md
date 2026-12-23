## ADDED Requirements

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

### Requirement: A mirror declares many mappings at once

`flake.safix.mirrors.<name>` SHALL select declared entries by user, by declared group and by name pattern, and SHALL expand at evaluation into one mapping per selected entry for each target the mirror names, named `<name>.<user>.<entry>`, with `{user}` and `{name}` replaced in each address template.
Every refusal a hand-written mapping of that target meets SHALL apply to each expanded mapping.

#### Scenario: A mirror between two stores

- **WHEN** a mirror selects alice's entries matching `grafana-*` and names KeePassXC under `{user}/{name}` and Bitwarden in folder `safix` under `{name}`, both two-way
- **THEN** evaluation yields one KeePassXC mapping and one Bitwarden mapping for each matching entry
- **AND** `safix sync` converges each entry across both stores as one group

#### Scenario: A mirror colliding with a hand-written mapping is refused

- **WHEN** a mirror's address template yields an address a hand-written mapping of the same target already names
- **THEN** evaluation refuses, naming both mappings and the address

### Requirement: audit reports every multiply-mapped entry in one table

`safix audit` SHALL report, beside the per-target findings, one row for each safix entry that more than one selected mapping names, with one cell per mapping saying whether that store agrees with safix, differs, holds nothing, or could not be read, and SHALL write nothing.

#### Scenario: Drift across three stores in one table

- **WHEN** an entry is mapped to KeePassXC, Bitwarden and 1Password and only Bitwarden differs
- **THEN** `safix audit` prints one row for the entry with KeePassXC and 1Password agreeing and Bitwarden differing, and no value
- **AND** `safix audit --json` carries the same row in its `audit/1` document
