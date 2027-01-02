## MODIFIED Requirements

### Requirement: An edit preserves everything the declaration does not name

The transport SHALL retain undeclared JSON members returned by the client and SHALL NOT promise that a JSON edit preserves a passkey.
It SHALL mark new Logins and refuse an edit of an unmarked Login unless the mapping declares `replaces_passkey = true` or its Nix equivalent `replacesPasskey = true`.

#### Scenario: A two-way import would edit the Login

- **WHEN** an unacknowledged unmarked Login would receive a new agreement
- **THEN** audit identifies the mapping and sync refuses before writing either side

#### Scenario: An edit is acknowledged

- **WHEN** the mapping permits the edit and the item version still agrees
- **THEN** the outgoing JSON retains unrelated fields and sections

### Requirement: No check of this repository ever runs the real 1Password command, and the absence is stated

Hermetic checks SHALL imitate authenticated operations.
A separate, manually approved service job SHALL use the pinned client with a service account limited to one empty test vault and report request usage.

#### Scenario: The token sees another vault

- **WHEN** the visible vaults are not exactly SafixTest
- **THEN** the service job stops before writing

## ADDED Requirements

### Requirement: Bound service account requests and make cleanup repeatable

Outside Connect, a run SHALL check the session once, list each accessible vault once and read uniquely listed items by ID.
It SHALL still check an existing version immediately before an edit and read back a successful write.
The first request limit SHALL stop further client calls and point to the reset time.

#### Scenario: A listed item disappears

- **WHEN** an item ID was listed but the client no longer finds it
- **THEN** safix refuses that mapping rather than creating a replacement by title

#### Scenario: An edit reaches the limit

- **WHEN** the service refuses the first edit because the allowance ran out
- **THEN** safix issues no further requests and a new run after reset converges

#### Scenario: Insufficient allowance for the protected run

- **WHEN** any of daily account requests, hourly token reads or hourly token writes is missing or insufficient
- **THEN** the workflow refuses before creating or deleting an item

#### Scenario: Cleaning up after a quota reset

- **WHEN** the owner approves cleanup for run 123 and the test vault holds items from runs 123 and 1234
- **THEN** the workflow deletes only run 123 by item ID, checks again for leftovers and reports run 1234
