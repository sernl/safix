## MODIFIED Requirements

### Requirement: Delivery never writes the repository

`env` SHALL NOT generate, prompt for, store or commit any value, and `run` SHALL store and commit only a value typed at the terminal for an entry declared `prompt` or under `--set-missing`.
Neither SHALL mint a value or modify any other file under the repository or vault root.

#### Scenario: A declared generator does not run

- **WHEN** a selected entry declares `generate` or a generator and holds no value
- **THEN** the run refuses with `safix::value_missing`, naming `safix generate`
- **AND** the repository's status is unchanged

#### Scenario: A value asked for and not stored

- **WHEN** a run asks for an entry declared `stored = false`, or for any entry under `--ask-missing`
- **THEN** the repository's history and status are unchanged

## ADDED Requirements

### Requirement: run asks for a prompted entry holding no value

When a selected entry, or one a selected entry is composed or extracted from, is declared `prompt` and holds no value, `run` SHALL ask for it at the terminal, store and commit the answer, and deliver it.
`prompt = true` SHALL be asked for and stored as `set --missing` does, and a `prompt` table SHALL be asked for with its type and description and stored as `generate` does.
An entry that holds a value SHALL NOT be asked for.

#### Scenario: The first run asks and later ones do not

- **WHEN** `token` is declared `prompt = true` and holds no value, and `safix run --only token -- <command>` runs twice
- **THEN** the first run asks for it, commits it and starts the command with it, and the second asks for nothing

#### Scenario: An empty answer

- **WHEN** the question is answered with nothing
- **THEN** nothing is stored and the run is refused with `safix::value_missing`

#### Scenario: A table prompt

- **WHEN** `pem` is declared `prompt = { type = "multiline-hidden", description = "the key" }`
- **THEN** both `safix generate <user> pem` and a run selecting it ask for several lines without echo, showing `the key`

### Requirement: run asks for an unstored entry each time and keeps nothing

A run SHALL ask once for each entry declared `stored = false` that is selected or that a selected entry is composed from, and SHALL deliver the answer with the entry's `variable`, `as_path`, `encoding`, `extract` and masking as it delivers a stored value.
The answer SHALL reach the command alone: no file, commit, record or digest of it SHALL be written, apart from the staging root of an entry delivered as a file.

#### Scenario: Asked for at each run

- **WHEN** `otp` is declared `stored = false` and two runs selecting it are answered differently
- **THEN** each command receives its own answer, and neither answer is found in the repository, its history or the access log

#### Scenario: Composed from an unstored entry

- **WHEN** a scope lists `login`, composed from `${OTP}`, and `otp`
- **THEN** the run asks for `otp` once and delivers both

#### Scenario: An empty answer

- **WHEN** the question is answered with nothing
- **THEN** a required entry is refused with `safix::answer_empty` before anything is decrypted, and an optional one is left out

#### Scenario: A presence group

- **WHEN** an unstored entry shares an `exactly_one` group with a stored one
- **THEN** a run asks for it only while the stored one holds no value

### Requirement: run asks in the order of the selection

Questions SHALL follow the order of the scope's list, or of `--only`, or the names' order under `--all`, an entry read by a composed one standing where that one does, and those whose answers are stored SHALL come first.

#### Scenario: A scope's order

- **WHEN** a scope lists `mid`, composed from `${ZETA}` and `${ALPHA}`, and then `alpha`, and both components are unstored
- **THEN** the run asks for `zeta`, then `alpha`, once each

### Requirement: run settles the reason and the stores before it asks

`run` SHALL settle the reason for the access, and then ask the mapped stores of the entries that declare `fallback`, before it puts any question to the operator.
It SHALL ask only for what no store holds, and SHALL judge a presence group by what the stores answered.
Every stored answer SHALL be committed before an unstored value is asked for.

#### Scenario: No reason is given

- **WHEN** a reason is required, none is given, and the run selects `token`, declared `prompt = true`, holding no value
- **THEN** the run is refused with `safix::reason_required`, nothing is asked for and nothing is committed

#### Scenario: A store and the operator in one run

- **WHEN** a run selects `held`, which openbao holds, `kept`, declared `prompt = true` with a `fallback` holding no such item, and `code`, declared `stored = false`
- **THEN** openbao is asked for both, `kept` is asked for and committed, `code` is asked for, and one access record names `held` under `fallback` and `code` under `asked`

#### Scenario: A group a store satisfies

- **WHEN** `code`, unstored, shares an `exactly_one` group with `token`, which a store answers for
- **THEN** `code` is not asked for

### Requirement: --ask-missing asks without storing

Under `--ask-missing`, `run` SHALL ask for each entry `--set-missing` would ask for, an entry declared `prompt` included, and SHALL store nothing.
`--ask-missing` with `--set-missing` SHALL be refused as a usage error.

#### Scenario: A missing value for one run

- **WHEN** `token` holds no value and `safix run --ask-missing --only token -- <command>` is answered
- **THEN** the command receives the answer, and `token` still holds no value

#### Scenario: A generated entry

- **WHEN** the selection holds an entry a generator mints and that holds no value
- **THEN** the run is refused with `safix::value_missing` before anything is asked for

### Requirement: The questions are put to the terminal

An entry a declaration or `--ask-missing` has `run` ask for SHALL be read from the controlling terminal and never from standard input.
With no controlling terminal the run SHALL be refused with `safix::prompt_needs_terminal`, naming each, before anything is asked for or decrypted, and before a store is opened where the question is certain.
What was typed before a question appeared SHALL be discarded, and the terminal's attributes SHALL be restored however the run ends.

#### Scenario: No terminal

- **WHEN** a run selecting `otp` and `token`, both to be asked for, has no controlling terminal
- **THEN** it is refused naming both, and the command is not started

#### Scenario: No terminal, and a store decides

- **WHEN** a run with no terminal selects an entry declared `prompt = true` and `fallback`, and its store says the item does not exist
- **THEN** it is refused with `safix::prompt_needs_terminal` once the store has answered

#### Scenario: Typed ahead

- **WHEN** a line is typed while the declarations are evaluated
- **THEN** it answers nothing

#### Scenario: Interrupted

- **WHEN** Ctrl-C or Ctrl-D is typed at the question
- **THEN** the command is not started and the terminal's echo is on again

### Requirement: A verb that reads a stored value names an unstored entry as one

`get`, `view`, `set`, `edit`, `generate`, `import` and `env` SHALL refuse an entry declared `stored = false`, or one read from it, with `safix::entry_not_stored`, and SHALL NOT report it as holding no value or answer with another profile's.
`env --all` SHALL leave out such entries and name them on standard error.

#### Scenario: get

- **WHEN** `safix get alice otp` runs and `otp` is declared `stored = false`
- **THEN** it is refused with `safix::entry_not_stored`

#### Scenario: A profile that stops storing an entry

- **WHEN** the default profile stores `kept` and `production` declares it `stored = false`
- **THEN** `safix --profile production get alice kept` is refused, and does not print the default profile's value

#### Scenario: Everything but what is not stored

- **WHEN** `safix env --all --format json` runs
- **THEN** it prints the stored entries and names `otp` as left out
