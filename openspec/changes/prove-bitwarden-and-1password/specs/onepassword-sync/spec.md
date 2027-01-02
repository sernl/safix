## REMOVED Requirements

### Requirement: An edit preserves everything the declaration does not name

**Reason**: A JSON edit can remove a passkey even when the client returns the complete visible item.
**Migration**: Use a dedicated Login or acknowledge replacement on that mapping after checking the item.

### Requirement: No check of this repository ever runs the real 1Password command, and the absence is stated

**Reason**: A protected service job can exercise the licensed client outside the sandbox.
**Migration**: Keep authenticated operations simulated in hermetic checks and approve the service job separately.

## ADDED Requirements

### Requirement: Preserve visible members and require consent for unmarked Login edits

The transport SHALL retain undeclared JSON members returned by the client and SHALL NOT promise that a JSON edit preserves a passkey.
It SHALL mark new Logins and refuse an edit of an unmarked Login unless the mapping declares `replaces_passkey = true` or its Nix equivalent `replacesPasskey = true`.

#### Scenario: A two-way import would edit the Login

- **WHEN** an unacknowledged unmarked Login would receive a new agreement
- **THEN** audit identifies the mapping and sync refuses before writing either side

#### Scenario: What safix does not declare survives a write

- **WHEN** a mapping permits an edit and the item version still agrees
- **THEN** the outgoing JSON retains undeclared fields, including a one-time password and custom sections, from the existing item

### Requirement: Separate the protected service job from hermetic checks

Hermetic checks SHALL imitate authenticated operations.
A separate, manually approved service job SHALL use the pinned client with a service account limited to one empty test vault and report request usage.

#### Scenario: The package stays out of the closure

- **WHEN** a consumer evaluates the flake without allowing unfree packages
- **THEN** no check, package or development shell requires the unfree 1Password client

#### Scenario: What the model cannot establish is recorded beside it

- **WHEN** the transport's documentation describes client behavior
- **THEN** it distinguishes published commands and recorded responses from outcomes requiring a service account
- **AND** it names the round trips and permissions to check against the service before promotion

#### Scenario: The token sees another vault

- **WHEN** the visible vaults are not exactly SafixTest
- **THEN** the service job stops before writing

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
