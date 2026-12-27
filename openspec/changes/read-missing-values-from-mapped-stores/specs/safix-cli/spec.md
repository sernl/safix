# safix-cli delta

## MODIFIED Requirements

### Requirement: check's exit status follows its failing findings

`safix check` SHALL exit non-zero when at least one failing finding is reported and zero otherwise.
Every finding SHALL fail except the SSH tag-match note, a missing optional value, an entry resting on a fallback, and a tool found on `PATH` under a declaration file.
The closing line SHALL count failing findings only.

#### Scenario: Notes alone exit zero

- **WHEN** the only findings are tag-match notes
- **THEN** `check` prints them, closes by stating that no drift was found and that the notes above qualify it, and exits zero

#### Scenario: A failing finding beside a note exits non-zero

- **WHEN** a note and a failing finding are both reported
- **THEN** the closing line counts the failing finding and not the note
- **AND** `check` exits non-zero

### Requirement: check judges requiredness and presence groups per profile

`check` SHALL report a missing value as failing only for a required placement resting on no fallback, and otherwise as a note saying whether a default covers it.
It SHALL report a presence group as failing when an `at_least_one` group has no member present or an `exactly_one` group has other than one, naming the profile, the group and its members.
With no declaration file, every placement SHALL be required and the report SHALL be what it was before this requirement.

#### Scenario: An optional value is absent

- **WHEN** a declaration sets `default = "redis://localhost"` and no value is stored
- **THEN** `check` reports the entry as valueless and covered by its default, and exits zero for that finding

#### Scenario: Neither member of a group is present

- **WHEN** `PASSWORD` and `TOKEN` share `required = { at_least_one = "auth" }` and neither has a value in profile `production`
- **THEN** `check` fails, naming `production`, `auth`, and both members

#### Scenario: Presence is judged without decrypting

- **WHEN** `check` judges a presence group
- **THEN** it reads which keys each document holds and decrypts no value

### Requirement: `get`, `view` and `edit` accept `--reason` before their positional arguments

`get`, `view` and `edit` SHALL accept `--reason <text>` among their options, and their help and usage forms SHALL show it.
A `--reason` with no following value SHALL be refused as an option needing a value.

#### Scenario: The usage forms

- **WHEN** the help for `get`, `view` and `edit` is read
- **THEN** the forms are `get [--no-fallback] [--reason <text>] [<user>] <name>`, `view [--no-preview] [--reason <text>] [<user>] [<name>]` and `edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] <name>`
- **AND** each help names `SAFIX_REASON`, the access log, and `safix log`

#### Scenario: get's output is unchanged

- **WHEN** `safix get --reason "deploy" alice api-token` runs with the log enabled
- **THEN** standard output carries exactly the value bytes it carried before this change, and nothing about the record is written to standard output

## ADDED Requirements

### Requirement: check lists the entries that rest on a fallback

`check` SHALL report an entry that holds no value and declares `fallback` as the non-failing finding `safix::check::rests_on_fallback`, in place of a missing value.
The finding SHALL name its stores in order and the `safix sync` command that stores it from each, and SHALL say that no profile installs it.
`check` SHALL ask no store, and SHALL NOT report a presence group that has no member present and one resting on a fallback.

#### Scenario: An entry rests on a fallback

- **WHEN** a required entry declaring `fallback = ["openbao"]` holds no value
- **THEN** `check` lists it as resting on openbao, starts no store client, and exits zero for that finding
