## ADDED Requirements

### Requirement: Generated files no declaration names are reported and removed on confirmation

`check` SHALL report every file under the plaintext-output root or the generator-records root that no placement names, as `safix::check::generated_orphan`.
`safix prune` SHALL remove exactly those files after listing them and asking once, and SHALL commit the removal of the tracked ones as one commit.
`prune` SHALL NOT remove a ciphertext document.

#### Scenario: A removed declaration's records are reported

- **WHEN** a generated entry is removed from the declarations
- **THEN** `check` reports its definition and stamp records as `safix::check::generated_orphan`

#### Scenario: prune removes only those files

- **WHEN** `safix prune --yes` runs
- **THEN** the reported files are removed in one commit
- **AND** every file a remaining declaration names is unchanged

#### Scenario: prune with nobody answering is declined

- **WHEN** `safix prune` runs without `--yes` and its standard input ends before an answer
- **THEN** the run is refused with `safix::prune_declined` and nothing is removed
