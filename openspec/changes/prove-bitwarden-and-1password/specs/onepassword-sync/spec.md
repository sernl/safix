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
