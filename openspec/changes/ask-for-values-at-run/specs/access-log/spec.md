## MODIFIED Requirements

### Requirement: A record carries metadata and never a value

Each record SHALL be one JSON object on one line with `schema`, `time`, `run`, `seq`, `verb`, `mode`, `holder`, `entry` or `entries`, `outcome`, `reason`, `reason_source`, `actor` (`uid`, `user`, `agent`, `agent_variable`), `ppid` and `repository`, and for `run` only the program's first argument word and, where the run asked for values that nothing stores, `asked`, the names of those entries.
No record SHALL contain a value, a fragment of one, a digest of one, or a command's further arguments.

#### Scenario: A canary value never reaches the log

- **WHEN** an entry holding a canary string is read through `get`, `view` with preview, `edit` and every other value-revealing verb
- **THEN** the canary appears nowhere in the log file or its previous generation, as bytes or as any JSON escaping of them

#### Scenario: The entry name is metadata the documentation calls sensitive

- **WHEN** the concept page is read
- **THEN** it states that entry names, holder names, repository paths and reasons are recorded, that these can themselves be sensitive, and that the file is readable by its owner alone for that reason

#### Scenario: The record shape is versioned

- **WHEN** a record is written
- **THEN** its `schema` field is `access-log-record/1`, and the major number changes only when a field is removed or its meaning changes
- **AND** `safix log` reads every major it was released with

#### Scenario: A run that asked for a value

- **WHEN** a run asks for `otp`, declared `stored = false`, and is answered
- **THEN** its record's `asked` is `["otp"]`, the answer is nowhere in the log, and a run that asked for nothing has no `asked` field
