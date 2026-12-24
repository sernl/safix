## ADDED Requirements

### Requirement: A declared plan lands every value in its declared entry or none

A plan whose `deploymentTarget` is `declared` SHALL write each entry's value into the entry its `destination.user` holds under the entry's name, as the repository's declarations resolve it in the selected profile.
The run SHALL read every written value back under `targetIdentities` and compare it with its source byte for byte before anything is moved into place.
The run SHALL commit every written file, every definition stamp it records, and nothing else, in one commit whose message names no value.
A failure at any step before that commit SHALL leave every file as it was before the run and SHALL publish no receipt.

#### Scenario: A generated agenix plan migrates into safix.toml entries

- **WHEN** a plan generated from an agenix rules file is run in a repository whose `safix.toml` declares the generated entries
- **THEN** one commit holds every entry's ciphertext and stamp
- **AND** each value opens with the identity of each member of its audience to the source's bytes and with no other identity
- **AND** `safix check` reports no drift
- **AND** every source file keeps its bytes

#### Scenario: A value the target identities cannot read back lands nothing

- **WHEN** the plan's `targetIdentities` open none of the written candidates
- **THEN** the run is refused
- **AND** the repository's HEAD and working tree are unchanged
- **AND** no receipt exists

### Requirement: A declared plan states the audience it expects

A declared plan's `recipients` for an entry SHALL equal the recipients the declarations give that entry's file, comparing an SSH key by its type and key alone.
A difference SHALL be refused with the keys the declarations add and the keys they lack.
A declared plan SHALL be refused when it names `deploymentOutput`, `templates` or an entry `deployment`, or when an entry's destination names a file.

#### Scenario: A declaration that widened the audience is refused

- **WHEN** the declarations grant an entry to someone the plan's recipients do not name
- **THEN** the run is refused naming the extra key
- **AND** nothing is written

### Requirement: A declared plan does not overwrite a value

An entry that already holds exactly the source's bytes SHALL be left untouched and reported as already held.
An entry that holds different bytes SHALL be refused.
A declared plan whose receipt exists SHALL be refused, and `--abandon` SHALL refuse a declared plan.

#### Scenario: A completed plan is not run twice

- **WHEN** a declared plan that published its receipt is run again
- **THEN** the run is refused
- **AND** nothing is written
