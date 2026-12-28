# machine-readable-output Specification

## Purpose

The machine-readable report contract of the safix command.
It covers the one JSON document a reporting verb writes under `--json`, the version that document carries, how a refusal is reported to a program, and the rule that no report carries a secret value.
It also covers the committed JSON Schemas and the check that binds emitted output to them.

## Requirements

### Requirement: Standard output carries exactly one JSON document under --json

Under `--json`, a reporting verb SHALL write exactly one JSON object to standard output, followed by one newline, and nothing else.
Progress, prompts, confirmations and diagnostics from subprocesses SHALL go to standard error or the terminal.
The prose report SHALL NOT also be printed.

#### Scenario: A report is parseable from standard output alone

- **WHEN** `safix check --json` runs against a tree with findings
- **THEN** standard output parses as one JSON object with nothing before or after it except the final newline
- **AND** the prose report does not appear on either stream

#### Scenario: A prompt does not reach standard output

- **WHEN** `safix audit keepassxc --json` asks for the database password
- **THEN** the prompt is written to the terminal or standard error
- **AND** standard output still holds only the report document

#### Scenario: A verb that would print a value keeps standard output clean

- **WHEN** a code path reached under `--json` attempts to write raw output to standard output
- **THEN** that output goes to standard error instead, and the document stays the only content of standard output

### Requirement: Every document names its schema and major version

Every JSON document SHALL carry a top-level `schema` field of the form `<name>/<major>`, where `<name>` is the stem of a file committed under `schema/` and `<major>` is a positive integer.
The major SHALL stay the same across additive changes: a new optional field, a new finding code, a new outcome word.
The major SHALL increase when a field is removed, renamed or retyped, or when an existing code's meaning or its `fails` value changes.

#### Scenario: The schema field names a committed schema

- **WHEN** any `--json` document is emitted
- **THEN** its `schema` field is `<name>/<major>`, and `schema/<name>.schema.json` exists and pins that major

#### Scenario: A new finding does not move the major

- **WHEN** a release adds a finding code to `check`
- **THEN** `check` documents keep the same `schema` value
- **AND** a document from that release still validates against the previous release's schema for the same major

### Requirement: The exit status under --json is the prose mode's

For every reporting verb, the exit status under `--json` or `--explain` SHALL equal the exit status the same invocation gives without them over the same tree.
A refusal SHALL keep the exit status it has today.

#### Scenario: Failing findings exit non-zero in both modes

- **WHEN** `check` and `check --json` run over a tree whose only finding is a valueless name
- **THEN** both exit non-zero

#### Scenario: Notes alone exit zero in both modes

- **WHEN** `check` and `check --json` run over a tree whose only finding is the SSH tag-match note
- **THEN** both exit zero, and the document's `ok` field is `true`

#### Scenario: A lingering entry moves neither mode

- **WHEN** `audit --json` reports only lingering entries
- **THEN** it exits zero as `audit` does

### Requirement: Each check finding carries a stable code and an explicit fails flag

Each finding in a `check` document SHALL carry `code`, a stable string of the form `safix::check::<snake_case>`, and `fails`, the boolean that decides the exit status.
A code SHALL keep naming the same finding across releases.
A consumer SHALL be able to apply the exit rule without knowing any code: the run fails exactly when some finding has `fails` true.

#### Scenario: Codes are distinct and namespaced

- **WHEN** the finding codes are enumerated from the library
- **THEN** every code starts with `safix::check::`, no two are equal, and none equals a refusal code

#### Scenario: An unknown code is still judged

- **WHEN** a consumer written against an earlier release reads a finding whose code it does not know
- **THEN** the finding still carries `code`, `fails` and `remedies`, and the published schema for that major accepts it

#### Scenario: The ok field follows fails

- **WHEN** a `check` document is emitted
- **THEN** its `ok` field is true exactly when no finding has `fails` true

### Requirement: A refusal under --json is one refusal document on standard output

When an invocation carrying `--json` is refused, the command SHALL write one `refusal/1` document to standard output.
The document holds the refusal's stable `safix::` code, its message, its help where it has one, and the codes and messages of its causes.
Standard error SHALL carry the same rendering it carries without `--json`, selected by `SAFIX_ERROR_FORMAT` as today, and the exit status SHALL be unchanged.

#### Scenario: A refusal is machine-readable

- **WHEN** `safix check --json <user>` names a person the declarations do not declare
- **THEN** standard output is one document with `schema` equal to `refusal/1` and `code` equal to `safix::unknown_user`
- **AND** standard error carries the refusal as it does without `--json`
- **AND** the exit status is the one the refusal has without `--json`

#### Scenario: A usage error on a --json command line is a refusal document

- **WHEN** `safix list --json alice bob` is run
- **THEN** standard output is a `refusal/1` document with `code` equal to `safix::usage`

#### Scenario: A refusal is told apart from a report

- **WHEN** a program reads standard output after a non-zero exit
- **THEN** the `schema` field says whether the run was refused or reported failing findings

### Requirement: No report carries a secret value or a derivative of one

No JSON document, `--explain` output or `--dry-run` listing SHALL contain a secret value, a public output's contents, a mapped field's contents, or a digest, fingerprint or encoding of any of these.
A document MAY contain entry names, keys, file paths, recipients, subject names, policy names, timestamps from the per-value records, mapping names, far-side entry paths and field names, all of which the prose mode already prints.

#### Scenario: A canary never appears

- **WHEN** a fixture holds canary values on safix's side and on a bridge's far side, and every `--json` form, `check --explain` and `rotate --due --dry-run` runs over it, including runs that refuse
- **THEN** neither stream contains a canary, its SHA-256 in hex, its standard base64 encoding, or the sync agreement line computed from it

#### Scenario: A diverged mapped field is named and not shown

- **WHEN** `audit --json` reports a mapping whose declared fields differ
- **THEN** the document lists the field names and no field contents

### Requirement: Schemas are committed and printed by the schema verb

Every document shape SHALL have a hand-written JSON Schema, draft 2020-12, committed as `schema/<name>.schema.json` with `$id` `https://safix.invalid/schema/<name>.schema.json`.
`safix schema` with no argument SHALL list the names, one per line, and `safix schema <name>` SHALL print that file's bytes verbatim.
Neither form needs a repository, an evaluation or an identity.

#### Scenario: Printing a schema

- **WHEN** `safix schema check` runs in an empty directory
- **THEN** standard output is byte-identical to the committed `schema/check.schema.json` and the exit status is zero

#### Scenario: An unknown schema name

- **WHEN** `safix schema nonesuch` runs
- **THEN** it refuses with `safix::unknown_schema`, listing the names it knows

#### Scenario: The binary and the directory agree

- **WHEN** the schema names the binary embeds are compared with the files under `schema/`
- **THEN** the two sets are equal

### Requirement: Emitted output is bound to the committed schemas by a check

A flake check SHALL validate every committed schema against the draft 2020-12 metaschema, and every document the test suite emits against the schema its `schema` field names.
The check SHALL fail when a schema has no emitted example, or when a finding code from the library has no emitted example.
It SHALL also fail when an emitted finding is accepted only by the schema's shape for unknown codes.

#### Scenario: A field the schema does not know turns the check red

- **WHEN** the command emits a field in a known finding that the schema does not declare
- **THEN** the schema check fails naming the document and the field

#### Scenario: A new finding without a schema entry turns the check red

- **WHEN** a finding variant is added to the library and the command emits it
- **THEN** the schema check fails until the schema declares that code's shape

### Requirement: Reports state the declaration source and the selected profile

Every document that depends on the declarations SHALL carry `declaration`, an object naming the source kind (`flake`, `nix-entry` or `declaration-file`) and its repository-relative path, and `profile`, the selected profile's name.
Each entry in a `check` or `list` document SHALL carry `required`, `description`, `variable` and `scopes` as the selected profile's contract declares them.
No document SHALL carry a declared `default`.

#### Scenario: A Nix tree reports the default profile

- **WHEN** `check --json` runs in a repository with a flake and no `safix.toml`
- **THEN** `declaration.source` is `flake`, `profile` is `default`, and every entry has `required` true and `scopes` empty

#### Scenario: A declaration file's profile and scopes are reported

- **WHEN** `safix --profile production list --json` runs against a `safix.toml` that marks an entry optional and places it in a scope `api`
- **THEN** `profile` is `production`, that entry's `required` is false and its `scopes` holds `api`
- **AND** no field of the document holds the entry's declared default

### Requirement: Reports name the entries a run asks for

A `check` document SHALL carry one finding `safix::check::asked_each_run`, with `fails` false, for each entry of the reported profiles declared `stored = false`, and SHALL NOT report such an entry as holding no value.
A `list` document SHALL name those entries in `askedEachRun`, absent when there are none, and SHALL NOT hold them in `entries`.

#### Scenario: An unstored entry is noted

- **WHEN** `safix check --json` runs over a repository whose only finding is the unstored `otp`
- **THEN** the document holds the note, `ok` is true and the exit status is 0

### Requirement: Reports say which stored entries a run asks for

An entry in `entries` SHALL carry `prompt`, the type of its prompt, only where it is declared `prompt`.
No presence group SHALL be reported unsatisfied while one of its members is declared `stored = false` and could satisfy it.

#### Scenario: Nothing is asked for

- **WHEN** no declaration sets either field
- **THEN** no document carries `askedEachRun`, `prompt` or the finding

### Requirement: A staged value is described in the sync document

A `sync/1` mapping whose value was written to a version the store has not deployed SHALL carry `staged`, an object with the version's id as `version`, its number as `number` and the command that deploys it as `deploy`, and its `outcome` SHALL be `updated`.
Every other mapping SHALL carry no `staged`.

#### Scenario: A Worker's secret is staged

- **WHEN** `safix sync cloudflare-worker --json` stages a secret in version 8
- **THEN** the mapping's `outcome` is `updated` and `staged.number` is 8
- **AND** the document holds no value
