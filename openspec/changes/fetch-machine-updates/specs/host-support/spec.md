## ADDED Requirements

### Requirement: A machine reports its installation

Standalone and module installations SHALL report the generation, installation time, ciphertext digest by stored path, service actions and the last update attempt without disclosing a value or its digest.

#### Scenario: No reliable evidence

- **WHEN** SSH fails or the report is incomplete, interrupted or for another machine
- **THEN** the observation is unreachable or unknown, never current

### Requirement: A deployment can compare and restore machines

The operator SHALL be able to list current, behind, ahead, unhealthy, unreachable and unknown machines, skip current machines, and request restoration after a failed restart.

#### Scenario: A failed first restart

- **WHEN** the first machine cannot restart a service under rollback protection
- **THEN** it restores the previous installation without weakening trust and no later transfer begins
- **AND** the timer refuses to reapply that rejected bundle without an explicit retry

### Requirement: A timer installs authenticated updates

A machine with established trust SHALL fetch only its published bundle over HTTPS, with bounded resources and no installation authority in the fetch account.
It SHALL verify the roster, plan, ciphertext and ancestry before publication, retry with backoff and jitter, report failures and the age of its last success, and mark the installation stale past a configured age.
Failed attempts SHALL fail the unit, and checks between attempts SHALL succeed without sending duplicate notifications.
The machine SHALL support a credential read from a root-only file without exposing it in arguments, URLs or diagnostics.

#### Scenario: Publication in CI

- **WHEN** a project publishes machine bundles without signing or decryption identities
- **THEN** only approved plans can be published and no fleet index is written

#### Scenario: A hostile or unavailable source

- **WHEN** a bundle is tampered with, older, forked, for another machine or incomplete, or the server is unresponsive or has the wrong certificate
- **THEN** the old installation remains and the failure is reported

#### Scenario: Publication is interrupted

- **WHEN** storage fills, power fails or another update runs at the same time
- **THEN** recovery selects a complete verified generation and its corresponding trust record

#### Scenario: The clock moves back

- **WHEN** the last success is in the future
- **THEN** the timer reports the clock change and fetches immediately without weakening trust or relying on the old deadline

### Requirement: A system configuration controls its own service updates

An opted-in system SHALL verify the approved machine plan and accept only signed updates to its values, never its policy.
It SHALL preserve durable trust per document, plan and roster across system switches, and refuse volatile or damaged state with recovery instructions.

#### Scenario: The configuration was built before a password changed

- **WHEN** activation or reboot applies a newer policy with an older document
- **THEN** the machine keeps the newest verified document on that line, installs unaffected services and reports that the configuration was built without the latest values

#### Scenario: Not every document is safe to use

- **WHEN** a document forks, lacks authority under the recorded roster or cannot satisfy the closure's selector
- **THEN** the machine withholds that entry and dependent templates, installs the others and fails with names
- **AND** a document with early uses cannot confirm retirement and its changed early uses await a rebuild
