# access-log Specification

## Purpose

Record, for the person who runs safix, which entry was revealed through which verb, when, by what kind of caller and with what stated reason, and let that person or a repository require a reason before a value is revealed, without ever recording a value and without letting a repository weaken the person's own settings.

## Requirements

### Requirement: The access log is a record for the cooperative case, not a control

The documentation, the `log` help and the user config reference SHALL state that the access log is kept by and for the person running safix, that the same user can edit, truncate or delete it, and that any program running as that user can read the ciphertext and identity without safix and so leave no record.
No document SHALL describe the log as tamper-evident, authoritative or an access control.

#### Scenario: The limit is stated where the log is introduced

- **WHEN** the concept page for the access log, the `log` help text and the user config reference are read
- **THEN** each states that the log records what safix was asked to reveal and that it cannot record access that bypasses safix
- **AND** each states that the same user can alter or remove it

#### Scenario: What the reason requirement is for is stated

- **WHEN** the documentation of the reason requirement is read
- **THEN** it states that the requirement asks a cooperative caller, typically a coding agent, to say why, and that any caller can supply any text
- **AND** it states that agent detection is a heuristic over environment variables that a caller can unset

### Requirement: The verbs that reveal a value accept a reason

`get`, `view`, `edit` and `identity backup` SHALL accept `--reason <text>`, as SHALL every later verb whose purpose is delivering a value to a caller (`run`, `env`, and the `provider` endpoint).
Where the flag is absent, a non-empty `SAFIX_REASON` SHALL supply the reason, except in a coding-agent session.
The flag SHALL win where both are given, and the record SHALL state which source supplied it.

#### Scenario: The environment does not answer for an agent

- **WHEN** `CLAUDECODE=1` and `SAFIX_REASON=because` are set and `safix get alice api-token` runs without `--reason`
- **THEN** the run is refused with `safix::reason_required`, stating that `SAFIX_REASON` is not taken from an agent session, because a variable exported once answers for every later run
- **AND** the refused record carries `reason_source` `environment`
- **AND** the same run with `--reason`, or a provider request carrying a reason in its protocol, is allowed

#### Scenario: The flag supplies the reason

- **WHEN** `safix get --reason "rotate the deploy key" alice api-token` runs
- **THEN** the record for that access carries the reason `rotate the deploy key` with source `flag`

#### Scenario: The environment supplies the reason where the flag is absent

- **WHEN** `SAFIX_REASON` is `nightly backup` and `safix get alice api-token` runs without `--reason`
- **THEN** the record carries the reason `nightly backup` with source `environment`

#### Scenario: The flag wins over the environment

- **WHEN** both are given with different text
- **THEN** the record carries the flag's text with source `flag`

#### Scenario: A verb that reveals no value does not take a reason

- **WHEN** `--reason` is given to `list`, `check`, `set` or any other verb that reveals no value
- **THEN** the run is refused with that verb's usage form, because a reason accepted and recorded nowhere would claim a record that does not exist

### Requirement: A reason is bounded text

A reason SHALL be refused with `safix::reason_unusable` when it is empty after trimming whitespace, longer than 512 bytes, not valid UTF-8, or contains a control character, before anything is decrypted.
The refusal SHALL name which of the four it is and SHALL NOT echo the text.

#### Scenario: A newline in a reason is refused

- **WHEN** `--reason` carries a line feed
- **THEN** the run is refused with `safix::reason_unusable` naming the control character, before anything is decrypted

#### Scenario: A long reason is refused rather than truncated

- **WHEN** `--reason` carries 513 bytes
- **THEN** the run is refused with `safix::reason_unusable` naming the 512-byte limit

### Requirement: The reason requirement has three levels and a repository can only raise it

The requirement SHALL be one of `never`, `agents` (only when a coding agent is detected) or `always`, ordered by strictness.
The effective level SHALL be the strictest of the user's level, default `agents`, and the repository's level, default `never`.
No environment variable and no repository setting SHALL lower the effective level below the user's.

#### Scenario: A repository raises the requirement

- **WHEN** the user's level is `agents`, the repository declares `always`, and a person with no agent detected runs `safix get alice api-token` without a reason
- **THEN** the run is refused with `safix::reason_required`, naming the repository declaration as what required it

#### Scenario: A repository cannot lower the requirement

- **WHEN** the user's level is `always` and the repository declares `never` (`require_reason = false` in `safix.toml`)
- **THEN** a run without a reason is refused with `safix::reason_required`, naming the user config as what required it

#### Scenario: The user lowers the requirement in their own config

- **WHEN** the user config sets the level to `never` and the repository declares nothing
- **THEN** an agent session runs `safix get` without a reason and is not refused

#### Scenario: secretspec's false is accepted and means no strengthening

- **WHEN** a `safix.toml` carries `[project] require_reason = false`
- **THEN** it is accepted, the repository's level is `never`, and the documentation lists this as a difference from secretspec, where the project file can lower the requirement

### Requirement: A missing required reason is refused before decryption and names the flag

When the effective level requires a reason and none is supplied, the run SHALL be refused with `safix::reason_required` before any value is decrypted and before any selection is offered.
The refusal SHALL name `--reason` and `SAFIX_REASON`, the setting that required it, and, where agent detection fired, the variable that matched.

#### Scenario: An agent session without a reason

- **WHEN** `CLAUDECODE=1` is set, the effective level is `agents`, and `safix get alice api-token` runs without a reason
- **THEN** the run is refused with `safix::reason_required`
- **AND** the refusal names `--reason`, `SAFIX_REASON`, the user's level `agents`, and `CLAUDECODE` as the variable that matched
- **AND** nothing was decrypted

#### Scenario: The picker does not open without a required reason

- **WHEN** a reason is required and `safix view` runs with no name and no reason
- **THEN** the run is refused before the selection is drawn and before any preview decrypts

#### Scenario: The refusal is recorded

- **WHEN** a run is refused with `safix::reason_required` and the log is enabled
- **THEN** the log holds a record of that request with outcome `refused` and the refusal's code

### Requirement: A coding agent is detected from a published table of environment variables

The runtime SHALL classify a run as an agent session when `SAFIX_AGENT` is set non-empty or when any variable in its agent table is set non-empty (or, where a row says so, equal to a stated value).
The table SHALL be listed in the environment reference with each row's agent name and source, and SHALL be the only place detection reads.

#### Scenario: The explicit opt-in

- **WHEN** `SAFIX_AGENT=1` is set and no other agent variable is
- **THEN** the run is an agent session and the record names the agent as `unknown` with the variable `SAFIX_AGENT`

#### Scenario: A known variable is matched

- **WHEN** `CODEX_SANDBOX` is set non-empty
- **THEN** the run is an agent session and the record names the agent `codex` and the variable `CODEX_SANDBOX`

#### Scenario: Nothing matched

- **WHEN** no variable in the table and not `SAFIX_AGENT` is set
- **THEN** the run is not an agent session and the record says so

#### Scenario: Detection cannot be turned off by a variable

- **WHEN** the documentation of detection is read
- **THEN** it states that no variable suppresses detection and that a caller can evade it by unsetting the variables, which is why `always` exists

### Requirement: One record per decryption, written before the value is decrypted

While the log is enabled, every decryption a value-revealing verb performs for a caller SHALL be preceded by one appended and flushed record, so a run killed after the decryption still left its record.
A record SHALL state that safix began to reveal the entry, not that the value reached anyone.

#### Scenario: get writes its record first

- **WHEN** `safix get alice api-token` runs with the log enabled
- **THEN** one record with verb `get`, holder `alice` and entry `api-token` is in the log before the decryption subprocess starts

#### Scenario: A decryption that fails still has its record

- **WHEN** the record is written and the decryption then fails
- **THEN** the record stays and no second record is written for the failure

#### Scenario: edit writes one record for the staged value

- **WHEN** `safix edit alice api-token` runs
- **THEN** one record with verb `edit` is written before the current value is decrypted into staging

### Requirement: Each picker decryption is one access

When `view` or `edit` offers a selection, each preview decryption SHALL be one record with mode `preview`, and the decryption of the chosen entry SHALL be one record with mode `chosen`.
Entries the highlight passed through without resting, and every entry under `--no-preview`, SHALL have no record because they are not decrypted.

#### Scenario: Resting on two entries and choosing one

- **WHEN** the operator rests on `api-token`, moves to rest on `db-password`, and chooses it in `view`
- **THEN** the log holds three records from that run: `api-token` with mode `preview`, `db-password` with mode `preview`, and `db-password` with mode `chosen`

#### Scenario: Passing through without resting

- **WHEN** the highlight moves through several entries without pausing
- **THEN** none of those entries has a record

#### Scenario: No preview, no preview records

- **WHEN** `view --no-preview` runs and the operator chooses `api-token`
- **THEN** the run leaves exactly one record, `api-token` with mode `chosen`

#### Scenario: A preview record cannot be written

- **WHEN** the log fails during a selection and the failure mode is `refuse`
- **THEN** that preview is not decrypted and the preview region says the access could not be recorded, and the selection stays usable as a failed preview does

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

### Requirement: The log lives in the user's state directory, owner-only

The log SHALL be `$XDG_STATE_HOME/safix/access.jsonl`, falling back to `$HOME/.local/state` as the picker's state does, unless the user config names another absolute path.
The directory SHALL be created `0700`, the file `0600`, a wider mode on an existing file SHALL be tightened, and the file SHALL be opened without following a symbolic link.

#### Scenario: A first write creates an owner-only file

- **WHEN** the first record is written
- **THEN** the directory is mode `0700` and the file mode `0600`

#### Scenario: A symbolic link planted at the log path is not followed

- **WHEN** the log path is a symbolic link
- **THEN** nothing is written through it and the failure mode applies, naming the path

#### Scenario: A log inside the repository is refused

- **WHEN** the configured path lies inside the repository's working tree
- **THEN** the user config is refused with `safix::user_config_unusable`, because a record there would be one `git add` from being published

### Requirement: The log is bounded and keeps the newest records

When appending a record would take the file past the cap, default 1 MiB, the runtime SHALL first rename the file to `access.jsonl.1`, replacing any earlier one, and start a new file.
Total size SHALL therefore stay under twice the cap, and the newest records SHALL never be the ones dropped.

#### Scenario: Rotation at the cap

- **WHEN** the file is within one record of the cap and a record is appended
- **THEN** the earlier contents are in `access.jsonl.1`, the new record is the first line of `access.jsonl`, and both files are mode `0600`

#### Scenario: The reader reads both generations

- **WHEN** `safix log` runs after a rotation
- **THEN** it prints records from `access.jsonl.1` before those from `access.jsonl`

### Requirement: Concurrent runs append whole records

Appends and rotation SHALL happen under an exclusive lock on a lock file beside the log, each record written by one write of one complete line, so two safix processes appending at once leave every record whole and none lost.

#### Scenario: Two processes append at once

- **WHEN** many safix processes each append records to the same log concurrently
- **THEN** every line in the log parses as one record and the count equals the number appended, across a rotation as well

### Requirement: The failure mode is the user's choice and defaults to refusal

When the log is enabled and a record cannot be appended, with failure mode `refuse` (the default) the run SHALL be refused with `safix::access_log_unwritable` before decryption, naming the path, the cause and the `on_failure` setting.
With `warn`, the run SHALL print one warning naming the same and proceed.

#### Scenario: An unwritable log refuses by default

- **WHEN** the state directory is read-only and `safix get alice api-token` runs with no user config
- **THEN** the run is refused with `safix::access_log_unwritable` and nothing was decrypted

#### Scenario: The user chose to fail open

- **WHEN** the user config sets `on_failure = "warn"` and the log cannot be written
- **THEN** standard error carries one warning naming the path and the cause, and the value is delivered

#### Scenario: The reason for the default is recorded

- **WHEN** the documentation of the failure mode is read
- **THEN** it states that refusal is the default so a log made unwritable by another process shows up as a refusal rather than a silent gap, and that the refusal happens before decryption so it costs nothing that cannot be retried

### Requirement: Only the user's own config file can weaken logging

`$XDG_CONFIG_HOME/safix/config.toml` (else `$HOME/.config`) SHALL be the only source of `enabled`, `path`, `max_size`, `on_failure` and the user's reason level.
It SHALL be refused with `safix::user_config_unusable` when it is not a regular file owned by the running user or by root, is group- or world-writable, lies inside the repository's working tree, or carries an unknown key or a malformed value.

#### Scenario: A config owned by root is read

- **WHEN** the config is a home-manager link into the Nix store, owned by root and writable by no one
- **THEN** it is read, because root can already act as the running user, so trusting its file adds no writer

#### Scenario: A repository cannot disable a user-enabled log

- **WHEN** the user config enables the log, and the repository's `safix.toml`, its Nix declarations and the environment the repository's tooling sets all try to disable or redirect it
- **THEN** the run's record is written to the user's configured path
- **AND** no repository field or environment variable that disables, redirects, caps or fails the log open exists for the attempt to use

#### Scenario: A config file planted in the repository is refused

- **WHEN** `XDG_CONFIG_HOME` points inside the repository's working tree and a `safix/config.toml` there disables the log
- **THEN** a value-revealing verb is refused with `safix::user_config_unusable`, naming the file and that it lies inside the repository

#### Scenario: A group-writable config is refused

- **WHEN** the config file is mode `0664`
- **THEN** a value-revealing verb is refused with `safix::user_config_unusable`, naming the mode

#### Scenario: No config file means the defaults

- **WHEN** no config file exists
- **THEN** the log is enabled at the default path with a 1 MiB cap, failure mode `refuse`, and the user's reason level `agents`

#### Scenario: Turning the log off is the user's act

- **WHEN** the user config sets `enabled = false`
- **THEN** no record is written and no log file is created
- **AND** a repository that raises the reason requirement still has it enforced, because the requirement does not depend on the log

### Requirement: Machine-facing and bridge paths are not logged

`install`, activation, `sync`, `audit`, `generate` and `rotate` SHALL write no record and SHALL NOT read the user config, because they reveal no value to a caller.

#### Scenario: Activation runs with no user state

- **WHEN** `safix install` runs during activation with no `HOME` and no state directory
- **THEN** it behaves exactly as it did before this change, writes no record, and is not refused for the log

### Requirement: A value read from a mapped store is recorded with the store that answered

A value `run`, `env` or `get` reads from a mapped store SHALL be recorded once the store has answered and before any value of the run is delivered.
Where that record cannot be written under the failure mode `refuse`, nothing SHALL be delivered.
The record SHALL carry `fallback`, an object of each such entry to the word of the store that answered, and every other record SHALL omit it.

#### Scenario: The store that answered is recorded

- **WHEN** `safix run` reads `api_token` from 1Password with the log enabled
- **THEN** the run's one record is in the log before the command is started, its `fallback` is `{"api_token": "1password"}`, and `safix log` shows the store beside the entry

#### Scenario: One record for both sources

- **WHEN** a run took `held` from openbao and was answered for `code`, declared `stored = false`
- **THEN** its one record carries `"fallback": {"held": "openbao"}` and `"asked": ["code"]`

#### Scenario: A store that refused leaves no record

- **WHEN** the store ends the run with its refusal
- **THEN** no value was revealed and no record is written

#### Scenario: safix held every value

- **WHEN** no value of a run came from a store
- **THEN** its record is the one it wrote before this field existed
