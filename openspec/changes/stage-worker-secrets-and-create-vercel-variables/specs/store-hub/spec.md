## ADDED Requirements

### Requirement: A store can take back a write it cannot confirm

After a store's last write of a run the engine SHALL ask its adapter once which of the run's writes the store does not hold as asked, and SHALL report each of those as refused with the adapter's reason instead of as written.
A store that names none SHALL be reported as before.

#### Scenario: A store finds that a write did not hold

- **WHEN** an adapter names a mapping's write as unconfirmed after the last write
- **THEN** the mapping is reported as refused with that reason and the run fails

#### Scenario: A repository that declares no such store

- **WHEN** `safix sync` runs over stores that confirm each write by itself
- **THEN** its report is what it was before the engine asked
