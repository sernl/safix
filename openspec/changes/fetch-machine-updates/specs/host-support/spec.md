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

A trusted machine SHALL fetch only its own bundle over HTTPS with bounded resources and an unprivileged downloader.
It SHALL verify the roster, plan, ciphertext and ancestry before publication.
It SHALL retry with backoff and jitter and report age and staleness.
Failure SHALL fail the unit without repeat alerts between retries.
The machine SHALL read credentials only from a root-only file and keep them out of arguments, URLs and diagnostics.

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

#### Scenario: Returning to a configuration that uses a rotated document

- **WHEN** a machine receives a newer value, runs an older system that omits its entry and returns offline
- **THEN** the newest accepted value is available again, including when another document changed in between
- **AND** the older system never reports the omitted entry as installed

#### Scenario: Persistent state cannot be written

- **WHEN** a machine boots with a complete recorded selection and its state directory is full or read-only
- **THEN** it installs that selection without requiring a new persistent record
- **AND** missing bookkeeping cannot make an old receipt count as a current installation

#### Scenario: A different system boots without writable state

- **WHEN** a different generation starts with a complete prior selection but state storage is full or read-only
- **THEN** the installer uses the verified merge of stored and closure documents and warns that it cannot record the selection
- **AND** it neither accepts deliveries nor reports installation evidence until a writable activation records the selection
