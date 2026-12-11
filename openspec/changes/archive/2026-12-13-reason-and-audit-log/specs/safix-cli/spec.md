## ADDED Requirements

### Requirement: `log` joins the closed subcommand set and `audit` keeps its meaning

The command SHALL accept `log`, listed in its help with one line, which prints the access log and changes nothing.
`audit` SHALL keep its existing meaning, the comparison of declared bridge mappings, and its help SHALL name `log` as the reader of the access log.

#### Scenario: The verb is discoverable

- **WHEN** the help enumerates the verbs, or an unknown subcommand is refused
- **THEN** `log` appears with its form and one-line meaning, among the read verbs

#### Scenario: `audit` is unchanged

- **WHEN** `safix audit` runs
- **THEN** its behaviour, output and exit status are those it had before this change
- **AND** its help states that the access log is read with `safix log`

### Requirement: `log` prints the access log, filtered, and never a value

`safix log [--name <name>] [--verb <verb>] [-n <count>] [--json]` SHALL print records oldest first across both generations, one aligned line each in prose, or the stored JSON lines unchanged with `--json`; the entry filter is `--name` because `--entry` is the global option that selects a declaration entrypoint.
It SHALL read the path the user config names and SHALL write no record of its own.

#### Scenario: The last records

- **WHEN** `safix log -n 5` runs
- **THEN** the five newest records are printed oldest first, each showing time, verb, mode, holder, entry, outcome, agent and reason

#### Scenario: Filters combine

- **WHEN** `safix log --entry api-token --verb get` runs
- **THEN** only records whose entry is `api-token` and whose verb is `get` are printed

#### Scenario: Raw lines for a program

- **WHEN** `safix log --json` runs
- **THEN** each stored line is printed byte for byte, so `jq` reads what safix wrote

#### Scenario: A reason is printed inertly

- **WHEN** a record's reason or entry name contains a character a terminal would interpret
- **THEN** the prose rendering shows it as a visible placeholder, as the picker's preview does

#### Scenario: No log yet

- **WHEN** no log file exists
- **THEN** `log` prints that nothing has been recorded, names the path it looked at, and exits zero

#### Scenario: A line that is not a record

- **WHEN** a line in the log does not parse as a record of a version this release reads
- **THEN** it is reported by line number as unreadable, the remaining records are still printed, and the exit status is non-zero

### Requirement: `get`, `view` and `edit` accept `--reason` before their positional arguments

`get`, `view` and `edit` SHALL accept `--reason <text>` among their options, and their help and usage forms SHALL show it.
A `--reason` with no following value SHALL be refused as an option needing a value.

#### Scenario: The usage forms

- **WHEN** the help for `get`, `view` and `edit` is read
- **THEN** the forms are `get [--reason <text>] [<user>] <name>`, `view [--no-preview] [--reason <text>] [<user>] [<name>]` and `edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] <name>`
- **AND** each help names `SAFIX_REASON`, the access log, and `safix log`

#### Scenario: get's output is unchanged

- **WHEN** `safix get --reason "deploy" alice api-token` runs with the log enabled
- **THEN** standard output carries exactly the value bytes it carried before this change, and nothing about the record is written to standard output
