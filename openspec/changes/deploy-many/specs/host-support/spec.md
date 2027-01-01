## ADDED Requirements

### Requirement: Deploy several standalone machines safely

Both project formats SHALL accept an optional SSH destination per machine and signed projects SHALL authenticate that rule.
Deploy SHALL accept ordered names or select eligible machines by name order, optionally by tag, explaining exclusions.
A single explicit address SHALL override the declared destination for one named target only.

#### Scenario: A mixed project

- **WHEN** the operator deploys all machines
- **THEN** pending, unaddressed and NixOS, nix-darwin or System Manager machines are named and skipped

#### Scenario: A preview finds a changed plan

- **WHEN** the operator requests a dry run
- **THEN** the proposed outputs and differences needing approval are shown without signing or connecting

#### Scenario: A signer reviews a fleet

- **WHEN** several machines need new plans
- **THEN** one prompt covers all changes and all bundles must pass verification before any transfer

#### Scenario: A first installation fails

- **WHEN** the first reachable machine refuses its bundle
- **THEN** no other transfer starts, even with keep-going
- **AND** only with keep-going may a connection failure advance to another first machine

#### Scenario: A later transfer fails

- **WHEN** the first transfer succeeded and a later one fails
- **THEN** transfers already running finish and new ones only start with keep-going
- **AND** at most the requested number run at once, defaulting to four
- **AND** an interrupt stops new transfers regardless of keep-going
- **AND** the command reports machine outcomes and totals in prose or JSON and exits unsuccessfully

#### Scenario: A single target needs a second factor

- **WHEN** exactly one target is selected
- **THEN** SSH can ask for credentials in the foreground and messages appear as they arrive
- **AND** several targets instead require noninteractive authentication or existing shared connections

#### Scenario: A connection goes silent

- **WHEN** a new SSH connection stops responding during installation
- **THEN** keepalive checks end the wait and the summary identifies the unacknowledged machine separately from refusals
- **AND** the operator is told to check host status before retrying
