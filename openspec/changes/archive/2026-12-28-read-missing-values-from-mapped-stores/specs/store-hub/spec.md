# store-hub delta

## ADDED Requirements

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
