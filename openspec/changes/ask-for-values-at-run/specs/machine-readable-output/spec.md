## ADDED Requirements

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
