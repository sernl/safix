# process-delivery Specification

## Purpose

Delivery of decrypted entries to one process the operator starts, or to a standard output in a named format: which entries are selected, under which variable names, through which channel, with which environment, and what each channel exposes by design and to whom.

## Requirements

### Requirement: run starts exactly one child with the selected entries

`safix run [<user>] <selection> -- <command> [args...]` SHALL decrypt the selected entries the user holds under the selected profile, start `<command>` once as a direct child with them, wait for it, and exit.
Every refusal SHALL be raised before the child is started, and no refusal SHALL be raised after it.

#### Scenario: The command receives the selected values

- **WHEN** `safix run --only api-token -- printenv API_TOKEN` runs for a user holding `api-token`
- **THEN** the child prints the stored value
- **AND** exactly one child process was started

#### Scenario: A refusal starts nothing

- **WHEN** any refusal of this capability applies to a run
- **THEN** the command is not started and no staging root exists afterwards

#### Scenario: A missing command is refused

- **WHEN** `safix run --all` is given with nothing after `--`, or without `--`
- **THEN** the run refuses naming the form `safix run [<user>] <selection> -- <command> [args...]`

### Requirement: Selection is explicit and never defaults to everything

`run` and `env` SHALL require exactly one of `--scope <scope>`, one or more `--only <entry>`, or `--all`, and SHALL refuse with `safix::selection_required` when none or more than one kind is given.
`--scope` SHALL name a key of the contract's `scopes`, and every entry it lists SHALL be held by the user; `--only` SHALL name an entry the user holds.

#### Scenario: No selection is a refusal

- **WHEN** `safix run -- make` is given with no selection flag
- **THEN** the run refuses with `safix::selection_required`, naming the three flags

#### Scenario: A scope selects its listed entries only

- **WHEN** a declaration file declares `[scopes.api] secrets = ["api-token"]` and the user holds `api-token` and `db-password`
- **THEN** `safix run --scope api -- cmd` delivers `API_TOKEN` and not `DB_PASSWORD`

#### Scenario: An unknown scope is refused with the declared ones

- **WHEN** `--scope` names no declared scope
- **THEN** the run refuses with `safix::unknown_scope`, listing the declared scopes

#### Scenario: An entry the user does not hold is refused

- **WHEN** `--only` names an entry the user does not hold, or a scope lists one
- **THEN** the run refuses with `safix::unknown_name`, listing what the user holds

#### Scenario: A Nix consumer names a scope through the declaration file

- **WHEN** a Nix consumer sets `flake.safix.declarationFile` to a `safix.toml` declaring `[scopes.api]`
- **THEN** `--scope api` selects exactly the entries that file lists

### Requirement: Each entry is delivered under one checked variable name

Each selected entry SHALL be delivered under the contract's `variable` for it, which is the declaration's `variable` override where one is declared and otherwise the entry name uppercased with `-` replaced by `_`.
A variable outside `[A-Za-z_][A-Za-z0-9_]*`, a reserved variable, and two selected entries sharing one variable SHALL each be refused, naming the entries, before anything is decrypted.

#### Scenario: The derived name

- **WHEN** the entry `grafana-admin-password` is delivered with no override
- **THEN** its variable is `GRAFANA_ADMIN_PASSWORD`

#### Scenario: An override wins

- **WHEN** the declaration of `node-env` sets `variable = "NodeEnv"`
- **THEN** the entry is delivered as `NodeEnv`

#### Scenario: A name that is not a variable is refused

- **WHEN** an entry named `1password-token` is selected with no override
- **THEN** the run refuses with `safix::variable_refused`, naming the entry and the override that remedies it

#### Scenario: A collision is refused before decryption

- **WHEN** `foo-bar` and `foo_bar` are both selected and neither has an override
- **THEN** the run refuses with `safix::variable_collision`, naming both entries and `FOO_BAR`
- **AND** no decryption was attempted

#### Scenario: A reserved variable is refused

- **WHEN** an entry would be delivered as `PATH`, `IFS`, `ENV`, `BASH_ENV`, `PS4`, `PROMPT_COMMAND`, `NODE_OPTIONS`, `PYTHONSTARTUP`, a name beginning `LD_`, `DYLD_`, `BASH_FUNC_` or `SAFIX_`, or any other name on the reserved list the reference publishes
- **THEN** the run refuses with `safix::variable_refused`
- **AND** the reason is recorded: the dynamic loader, the shell or an interpreter treats these as code or as search paths, so a delivered value there changes what the child executes

### Requirement: The contract's delivery fields are applied at delivery

For each selected entry `run` and `env` SHALL apply, in order: decryption, `encoding` decoding, `extract`, a conversion, then `composed`; and then deliver the result as a variable or, where `as_path` holds, as a file.
A required entry with no stored value and no `default`, and a selection violating a presence group, SHALL be refused naming every such entry at once.

#### Scenario: A default stands in for a missing optional value

- **WHEN** a selected entry has no stored value and declares `default = "info"`
- **THEN** its variable carries `info`

#### Scenario: A missing optional value is omitted

- **WHEN** a selected entry with `required = false` and no default has no stored value
- **THEN** its variable is absent from the child's environment, including any value the operator's environment held under that name

#### Scenario: Every missing required value is named at once

- **WHEN** two selected required entries hold no value
- **THEN** the run refuses with `safix::value_missing`, naming both and the verb that supplies each, `safix set` or `safix generate`

#### Scenario: A presence group is checked over the selection

- **WHEN** a presence group requires exactly one of two entries and the selection resolves both
- **THEN** the run refuses with `safix::presence_violated`, naming the group's entries

#### Scenario: An encoded value is decoded

- **WHEN** an entry declares `encoding = "base64"` and stores `aGVsbG8=`
- **THEN** it is delivered as `hello`
- **AND** a stored value outside the encoding's alphabet is refused with `safix::encoding_invalid`, naming the entry and not the value

#### Scenario: A field is extracted from a stored document

- **WHEN** an entry declares `extract = { format = "json", pointer = "/database/password" }` with `from` naming another entry
- **THEN** it is delivered as that field of the other entry's value
- **AND** the other entry is decrypted but not itself delivered unless it is selected

#### Scenario: A composed value is rendered from other entries

- **WHEN** an entry declares `composed = "postgres://${DB_USER}:${DB_PASSWORD}@db/app"`
- **THEN** it is delivered with each reference replaced by that entry's delivered value
- **AND** referenced entries the selection excludes are decrypted as inputs and not delivered

#### Scenario: A composed reference to a file-shaped entry inserts its path

- **WHEN** a composed template references an entry with `as_path` set
- **THEN** the path of that entry's staged file is inserted, and the file is staged for the child even when that entry is not selected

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

### Requirement: A value the environment cannot carry is delivered as a file or refused

A value containing a NUL byte SHALL NOT be delivered as an environment variable; the run SHALL refuse with `safix::value_not_environment_safe`, naming the entry and `as_path`.
Where the declaration names no `as_path`, an entry stored as a `binary` or `age` whole document SHALL be delivered as a file by default.

#### Scenario: A binary document is a file by default

- **WHEN** an entry stored with format `binary` is selected and no declaration file sets its `as_path`
- **THEN** its variable carries the path of a staged file holding the decrypted bytes

#### Scenario: NUL in an environment value is refused

- **WHEN** a value delivered as a variable contains a NUL byte
- **THEN** the run refuses with `safix::value_not_environment_safe`

#### Scenario: Non-UTF-8 bytes reach the environment exactly

- **WHEN** a value delivered as a variable is not valid UTF-8 and contains no NUL
- **THEN** the child's environment holds exactly those bytes

### Requirement: File-shaped values live in the run's staging root for the child's lifetime

`run` SHALL write each file-shaped value into one staging root established for the run under the plaintext-staging rules, at mode `0400`, deliver the file's absolute path as the entry's variable, and remove the root once the child has exited.
A run that selects no file-shaped value SHALL establish no staging root.

#### Scenario: The file is private and read-only

- **WHEN** a file-shaped value is delivered
- **THEN** the file's mode is `0400`, its directory's mode is `0700`, and both are owned by the operator

#### Scenario: The root goes when the child does

- **WHEN** the child exits normally, exits non-zero, or is killed by `SIGKILL`
- **THEN** after `run` returns no file of the staging root remains

#### Scenario: Environment-only delivery stages nothing

- **WHEN** every selected value is delivered as a variable
- **THEN** no staging root is established, and the run succeeds on a host with no memory-backed mount without `--allow-disk-staging`

#### Scenario: darwin requires the acknowledgement for a file

- **WHEN** a file-shaped value is selected on darwin
- **THEN** the run refuses with `safix::staging_not_memory_backed` unless `--allow-disk-staging` is given

### Requirement: The child inherits the operator's environment less what the selection excludes

The child's environment SHALL be the operator's environment with the delivered variables set, less every variable of an entry the user holds under the profile that the selection excludes, and less the identity variables `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SAFIX_AGE_KEY_FILE`, `SAFIX_AGE_SSH_KEY_PATHS` and `SAFIX_GNUPGHOME` unless `--inherit-identity` is given.

#### Scenario: A delivered value replaces an inherited one

- **WHEN** the operator's environment holds `API_TOKEN=old` and `api-token` is delivered
- **THEN** the child sees the stored value under `API_TOKEN`

#### Scenario: An excluded entry's variable is removed

- **WHEN** the operator's environment holds `DB_PASSWORD` and the user holds `db-password` but the selection excludes it
- **THEN** the child's environment has no `DB_PASSWORD`

#### Scenario: The decrypting identity is not handed on

- **WHEN** `run` is invoked with `SOPS_AGE_KEY_FILE` and `SOPS_AGE_KEY` set and without `--inherit-identity`
- **THEN** the child's environment holds neither
- **AND** with `--inherit-identity` both reach the child unchanged

#### Scenario: Nothing else is added

- **WHEN** the child's environment is compared with the operator's
- **THEN** the only additions are the delivered variables

### Requirement: Values reach the child's environment and files and nowhere else

No delivered value SHALL appear in any process's argument vector, in safix's own process environment, in a refusal, on safix's standard error, or in any file outside the run's staging root.
The child's three standard descriptors SHALL be inherited from `run` explicitly, except that under masking its standard output and standard error SHALL be pipes `run` reads.

#### Scenario: A canary is absent from every argument vector

- **WHEN** a run delivers a canary value to a child that sleeps
- **THEN** the canary is absent from the command line of safix, of the child, and of every process safix started on the way

#### Scenario: A canary is absent from safix's own environment

- **WHEN** the same run is inspected while the child sleeps
- **THEN** the canary appears in the child's environment and not in safix's

#### Scenario: A refusal names entries, never values

- **WHEN** any refusal of this capability is raised after a value was decrypted
- **THEN** its text and code contain the entry's name and no byte of its value

#### Scenario: A masked child sees pipes on its output

- **WHEN** a masked run starts a command at a terminal
- **THEN** the command's standard output is a pipe and its standard input is the terminal

### Requirement: run's exit status is the child's

`run` SHALL exit with the child's exit code; with `128 + n` when the child was ended by signal `n`; with 127 when the command cannot be found and 126 when it cannot be executed; and SHALL remove the staging root before exiting in every case.

#### Scenario: A failing command's code is reported

- **WHEN** the child exits 3
- **THEN** `run` exits 3

#### Scenario: A killed child is reported in the shell's convention

- **WHEN** the child is ended by `SIGKILL`
- **THEN** `run` exits 137 and no staging root remains

#### Scenario: A command that cannot start

- **WHEN** `<command>` names nothing on `PATH`
- **THEN** `run` exits 127, naming the command and no value

### Requirement: Signals reach the child once

While the child runs, `run` SHALL forward `SIGTERM` to it, and SHALL forward `SIGINT`, `SIGQUIT` and `SIGHUP` only when safix's process group is not the foreground process group of a controlling terminal.
`run` SHALL NOT exit on a forwarded signal; it SHALL wait for the child and exit with the child's status.

#### Scenario: A supervisor's termination reaches the child

- **WHEN** `SIGTERM` is sent to safix's process alone while the child runs
- **THEN** the child receives `SIGTERM` once, and `run` exits with the child's status after it exits

#### Scenario: A keyboard interrupt is not doubled

- **WHEN** the operator presses the interrupt key with `run` in the terminal's foreground
- **THEN** the child receives `SIGINT` exactly once, from the terminal

#### Scenario: An interrupt without a terminal is forwarded

- **WHEN** `SIGINT` is sent to safix's process with no controlling terminal
- **THEN** the child receives it once

### Requirement: env prints the selection in one named format

`safix env [<user>] <selection> --format shell|dotenv|json|gha` SHALL write the selected variables in that format and nothing else, SHALL refuse a file-shaped value with `safix::path_not_deliverable`, and SHALL refuse with `safix::env_to_terminal` when its standard output is a terminal unless `--allow-terminal` is given.

#### Scenario: A terminal is refused by default

- **WHEN** `safix env --all --format shell` runs with standard output on a terminal
- **THEN** it refuses with `safix::env_to_terminal`, naming `--allow-terminal`, before decrypting

#### Scenario: shell output round-trips arbitrary bytes

- **WHEN** `eval "$(safix env --only k --format shell)"` runs in a POSIX shell for a value containing a single quote, a newline and non-UTF-8 bytes
- **THEN** `printf %s "$K"` reproduces the stored bytes exactly
- **AND** each line has the form `export NAME='…'` with every `'` in the value written as `'\''`

#### Scenario: dotenv refuses what it cannot carry literally

- **WHEN** a dotenv value contains `'`, a carriage return, a newline or a non-UTF-8 byte
- **THEN** `env` refuses with `safix::value_not_representable`, naming the entry and the formats that carry it
- **AND** every other value is written `NAME='value'`, single-quoted so that no dotenv reader expands `$`

#### Scenario: json is one flat object

- **WHEN** `--format json` is given
- **THEN** standard output holds one JSON object mapping each variable to its value as a string
- **AND** a non-UTF-8 value is refused with `safix::value_not_representable`

#### Scenario: gha masks before it persists

- **WHEN** `--format gha` runs with `GITHUB_ENV` naming a file
- **THEN** standard output receives an `::add-mask::` command for every non-empty line of every value before anything is appended to that file
- **AND** each value is then appended to the file in the multi-line delimiter form, with a delimiter that occurs in no value

#### Scenario: gha masks the components of a composed value

- **WHEN** `--format gha` delivers an entry `composed` from another entry that is not selected
- **THEN** standard output receives an `::add-mask::` command for every non-empty line of the component's value as well as of the composed value, before anything is appended to the `GITHUB_ENV` file
- **AND** the component's variable is not appended

#### Scenario: gha without a runner is refused

- **WHEN** `--format gha` runs with `GITHUB_ENV` unset or empty
- **THEN** it refuses with `safix::github_env_unset` before decrypting

### Requirement: What delivery exposes is stated where it is used

The help for `run` and `env` and the command reference SHALL state, for each channel, what plaintext is exposed and to whom, and SHALL state that the child's output is not filtered for values unless masking applies, and what masking does not cover.

#### Scenario: The environment's readers are named

- **WHEN** the help for `run` is read
- **THEN** it states that a process environment is readable by processes running as the same user and by root for the child's lifetime, and is inherited by every process the child starts

#### Scenario: Output is not redacted

- **WHEN** the help for `run` is read
- **THEN** it states that masking replaces values only in the command's standard output and standard error, that a value shorter than 6 bytes is not masked, and that the command can still send a value anywhere else

### Requirement: An intermediary value is delivered to nothing

An entry declared `intermediary` SHALL be readable by generators, by `composed` values and by `safix get`, and SHALL NOT be installed by any profile, delivered by `run` or `env`, served by the secretspec provider or `safix credential`, or written to a password store or to clan.

#### Scenario: A composed value reads an intermediary that is not delivered

- **WHEN** `DB_SALT` is an intermediary and `DATABASE_URL` is composed from it, and `safix run --all` runs
- **THEN** the process receives `DATABASE_URL` and does not receive `DB_SALT`

#### Scenario: Naming an intermediary for delivery is refused

- **WHEN** `safix run --only` names an intermediary
- **THEN** the run is refused with `safix::intermediary_not_delivered` and no process starts

#### Scenario: An intermediary reaching a machine is refused

- **WHEN** a grant puts a machine in an intermediary's audience
- **THEN** evaluation fails naming the entry and the machine

#### Scenario: A mapping that would write an intermediary to a store is refused

- **WHEN** a store mapping, a clan bridge mapping or a declaration file names an intermediary in a mode other than a pull
- **THEN** evaluation fails naming the mapping and the entry

#### Scenario: A mirror passes over an intermediary

- **WHEN** a mirror's `names` and `scopes` match an intermediary
- **THEN** no mapping is expanded for it

#### Scenario: A credential helper does not answer from an intermediary

- **WHEN** an intermediary's variable is the one a credential helper answers with
- **THEN** a helper selecting every entry answers that it holds none, and one naming the entry is refused with `safix::intermediary_not_delivered`

### Requirement: run masks values in the command's output when asked

Under `--redact`, for a scope declared `redact = true`, and for an entry declared `redact = true`, `run` SHALL replace each masked value with `[REDACTED]` in what the command writes to standard output and standard error.
The masked values SHALL be the delivered values, every value one is composed or extracted from, and each file-delivered value's contents, less any entry declared `redact = false`; `--no-redact` SHALL mask nothing.

#### Scenario: A value on either stream is masked

- **WHEN** `safix run --redact --only api_token -- sh -c 'echo "$API_TOKEN"; echo "$API_TOKEN" >&2'` runs
- **THEN** both streams show `[REDACTED]` and neither holds the value

#### Scenario: An entry declared visible stays visible

- **WHEN** a scope is declared `redact = true` and one of its entries `redact = false`
- **THEN** a run of the scope without flags masks every other entry and prints that one unchanged

#### Scenario: Both flags are a usage error

- **WHEN** `--redact` and `--no-redact` are given together
- **THEN** the run is refused with `run`'s usage form before anything is decrypted

### Requirement: Masking matches a value's common spellings at any split

Each masked value SHALL be matched as its bytes, without one trailing line break, in standard and URL-safe base64 with and without padding, percent-encoded, and JSON-escaped, at any split across the command's writes.
A converted value SHALL also be matched as the bytes of each block delivered, and one delivered as DER as its PEM and as the lines `base64` wraps it into.
A spelling shorter than 6 bytes SHALL NOT be matched, and output that may begin a value SHALL be held back at most 100 ms.

#### Scenario: A value stalled before its last byte is masked once

- **WHEN** the command writes all of a value but its last byte, pauses longer than the hold, and then writes the last byte or exits
- **THEN** the output shows `[REDACTED]` once and no run of four or more bytes of the value

#### Scenario: Three leading bytes are the residue

- **WHEN** the command writes the first three bytes of a value, pauses longer than the hold, and writes the rest
- **THEN** the output shows those three bytes followed by `[REDACTED]`

#### Scenario: A value split across reads is masked

- **WHEN** the command writes a value whose bytes straddle the boundary of safix's read buffer
- **THEN** the value does not appear in the output

#### Scenario: Encoded spellings are masked

- **WHEN** the command prints the value base64-encoded, percent-encoded and inside a JSON string
- **THEN** none of the three spellings appears in the output

#### Scenario: A converted key is masked in both encodings

- **WHEN** a masked run is handed a private key as a DER file and prints the file, its base64, and the PEM `openssl` reads from it
- **THEN** each is printed as `[REDACTED]`

### Requirement: Masking leaves the command's process behaviour unchanged

Under masking, the command SHALL keep safix's standard input, its process group and safix's signal forwarding, and `run` SHALL exit with its status.
Once the command exits, `run` SHALL copy what its pipes hold and close them, without waiting for descendants that hold them open.
Masked values whose spellings exceed 1 MiB together SHALL be refused with `safix::redaction_too_large` before the command starts.

#### Scenario: A masked child keeps its status and signals

- **WHEN** a masked child exits 3, or is sent `SIGTERM` through safix, or is interrupted at the terminal
- **THEN** `run` exits 3, the child receives `SIGTERM` once, and the interrupt reaches it once

#### Scenario: A background descendant does not hold the run

- **WHEN** a masked command starts a background process that keeps the output open and exits
- **THEN** `run` exits with the command's status without waiting for the background process

### Requirement: run asks for the selected values it is missing when told to

Under `--set-missing`, at a terminal, `run` SHALL ask for each selected required entry that holds no value and has no generator, writing and committing each answer as `set --missing` does, and SHALL then start the command.
It SHALL NOT ask for an entry the selection does not name, and SHALL refuse with `safix::missing_needs_terminal` before reading anything when standard input is not a terminal.

#### Scenario: A fresh clone's run asks and starts

- **WHEN** `api_token` holds no value, `db_password` holds one, `other_key` holds none, and `safix run --set-missing --only api_token --only db_password -- <command>` runs at a terminal
- **THEN** it asks for `api_token` alone, commits the answer, and starts the command with both values

#### Scenario: No terminal

- **WHEN** the same run has no terminal on standard input
- **THEN** it is refused with `safix::missing_needs_terminal`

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

### Requirement: A certificate or key is converted in memory at delivery

`run` and `env` SHALL deliver a converted declaration as the first certificate of its source, every certificate after it, all of them, or the one PKCS#8 private key, as its `type` says.
Certificates SHALL keep the order they are stored in; whether each issued the one before it SHALL NOT be claimed to be verified.
The stored value and the key's structure SHALL NOT change.

#### Scenario: What is delivered is what openssl writes

- **WHEN** a bundle of a key, a leaf and two issuers, with text between the blocks, is delivered as each type and encoding
- **THEN** each value equals what `openssl` writes from the same certificate or key

#### Scenario: A private key in a bundle stays out of a chain

- **WHEN** a bundle holding a private key is delivered as a certificate, a chain or an issuer chain
- **THEN** the value holds certificates alone

### Requirement: What does not convert is refused by what it is

The source SHALL be read as PEM blocks, with LF or CRLF line endings and any text outside them, or as one DER structure.
Each block delivered SHALL carry the label its type delivers and hold one complete DER structure shaped as that type.

#### Scenario: A value that does not convert starts nothing

- **WHEN** the source is empty or malformed, holds a block whose label disagrees with its bytes, holds no certificate or no issuer where one is asked for, or for a key holds one in another structure, an encrypted one or several
- **THEN** the run refuses with `safix::key_unconvertible` before the command starts, naming the entry, the type and what was found
- **AND** no byte of the value, its label included, appears in the refusal

### Requirement: A value safix does not hold is read from the stores its entry names

When a selected entry, or one a selected value is composed or extracted from, holds no value in safix and declares `fallback`, `run`, `env` and `get` SHALL read it from the stores named, in order, each at the address its mapping declares.
A value safix holds SHALL win, and no store SHALL be opened for it.
A store SHALL be opened only when an entry reaches it, and once per run.

#### Scenario: safix holds the value

- **WHEN** an entry declaring `fallback = ["openbao"]` holds a value in safix and is delivered
- **THEN** safix's value is delivered and no store client is started

#### Scenario: Two entries rest on one store

- **WHEN** two selected entries are read from openbao
- **THEN** its session is checked once

### Requirement: A server only the repository names is not contacted

Before a store is opened, `run`, `env` and `get` SHALL compare each server address the declarations give a store they may ask with the one the store client's own environment variable names.
They SHALL ignore the case of scheme and host, the scheme's default port and a closing slash.
Where the variable is unset or differs, the run SHALL be refused with `safix::fallback_server_unconfirmed` before any client is started, and no flag SHALL waive it.

#### Scenario: The operator names no server

- **WHEN** `[openbao] address = "https://bao.example.com"` is declared, an entry resting on openbao is selected and neither `BAO_ADDR` nor `VAULT_ADDR` is set
- **THEN** the run is refused with `safix::fallback_server_unconfirmed`, naming the address, `BAO_ADDR` and `safix sync`, and no process of any store is started

#### Scenario: The operator names another server

- **WHEN** `VAULT_ADDR` names a server other than the one declared for hashicorp-vault
- **THEN** the run is refused alike, and neither server is contacted

#### Scenario: The operator names the same server

- **WHEN** `BAO_ADDR` is `HTTPS://Bao.Example.com:443/` and the declared address is `https://bao.example.com`
- **THEN** the declared address is asked

#### Scenario: A later store in the list

- **WHEN** `fallback = ["1password", "openbao"]` and openbao's declared address is not confirmed
- **THEN** the run is refused before 1Password is asked

#### Scenario: A deliberate sync

- **WHEN** `safix sync openbao` runs with no variable set
- **THEN** the declared address is reached as before

### Requirement: A client is not configured by the repository

`run`, `env` and `get` SHALL refuse with `safix::fallback_config_in_repository`, before any client is started, a store whose client's configuration variable or local configuration leads into the repository or its vault.
A declared setting that becomes part of a vendor's host name and is not letters, digits and hyphens, and a setting beginning with `-`, SHALL be refused alike with `safix::store_declaration_unreadable`.

#### Scenario: A kubeconfig in the clone

- **WHEN** `KUBECONFIG` names a file in the repository, by a relative path, an absolute one or a link, and an entry rests on kubernetes
- **THEN** the run is refused and kubectl is not started

### Requirement: Only "no such item" moves a delivery to the next store

The next store SHALL be asked only when the one before it answers that the item does not exist.
A store that is signed out, locked, unreachable, denies the read, finds several items, answers what safix cannot read, or holds the item without a value SHALL end the run with a refusal, and no later store SHALL be asked.

#### Scenario: The first store has no such item

- **WHEN** `fallback = ["openbao", "1password"]`, openbao answers that the path does not exist and 1Password holds the item
- **THEN** 1Password's value is delivered

#### Scenario: The first store is signed out

- **WHEN** openbao refuses the operator's token
- **THEN** the run ends with openbao's own refusal, 1Password is not started, and no command is started

#### Scenario: The item is there without a value

- **WHEN** the item exists in openbao and is empty
- **THEN** the run is refused with `safix::fallback_empty`, naming the entry, the store and the address, and 1Password is not asked

#### Scenario: No store holds it

- **WHEN** every store named answers that the item does not exist and the entry is required
- **THEN** the run is refused with `safix::value_missing`, naming each store and the address it was asked for

#### Scenario: An optional entry and a default

- **WHEN** no store holds an optional entry, or one declaring a `default`
- **THEN** the first is left out and the default of the second is delivered

### Requirement: A value read from a store is announced, delivered and not kept

Standard error SHALL name the entry and each store that answered for it, with the address, and SHALL NOT show the value.
Encoding, extraction, composition, file delivery and masking SHALL treat the value as they treat a stored one, byte for byte as the store holds it.
safix SHALL NOT write the value into the repository, cache it, commit it, or write to the store, and SHALL leave a two-way mapping's record of the last agreement as it was.

#### Scenario: The answer is named

- **WHEN** 1Password answers for `api_token`
- **THEN** standard error names `api_token`, `1password` and the item's address

#### Scenario: Nothing is stored

- **WHEN** a run delivered a value from a store
- **THEN** the repository's status and its head are what they were, and the store recorded no write

### Requirement: `--no-fallback` reads no store

`run`, `env` and `get` SHALL accept `--no-fallback`, under which an entry safix holds no value for is judged as if it declared no `fallback`.

#### Scenario: A required entry

- **WHEN** `safix run --all --no-fallback -- <command>` selects a required entry that rests on a fallback
- **THEN** it is refused with `safix::value_missing` and no store client is started

### Requirement: The stores are asked before the operator

Where an entry that rests on a fallback is also declared `prompt = true`, or is selected under `--set-missing` or `--ask-missing`, `run` SHALL ask its stores first and the operator only when each has said that it holds no such item.
A store that cannot answer SHALL end the run and SHALL NOT lead to a question.
`env` and `get` SHALL NOT put the question.

#### Scenario: A store holds a prompted entry

- **WHEN** `token` is declared `prompt = true` and `fallback = ["openbao"]`, and openbao holds it
- **THEN** the run delivers openbao's value with no terminal, and commits nothing

#### Scenario: No store holds it

- **WHEN** openbao answers that the item does not exist
- **THEN** the run asks for `token`, and stores the answer unless `--ask-missing` is given

#### Scenario: The store is sealed

- **WHEN** openbao cannot answer
- **THEN** the run ends with its refusal and nothing is asked for

### Requirement: What cannot change is refused before a store is asked

`run` and `env` SHALL refuse a selected required entry that holds no value, names no store and is not to be asked for before any store is opened, and SHALL judge presence groups once the stores have answered.

#### Scenario: Another entry is missing

- **WHEN** `other` holds no value and declares no `fallback`, beside `api_token` that declares one
- **THEN** the run is refused naming `other`, and no store client is started

#### Scenario: A presence group

- **WHEN** an `exactly_one` group holds one member stored in safix and one a store answers for
- **THEN** the run is refused with `safix::presence_violated`

#### Scenario: Only what no store holds is typed

- **WHEN** `run --set-missing` selects `api_token`, which openbao holds, and `other`, which nothing holds
- **THEN** `other` alone is asked for and committed, and `api_token` is delivered and not stored
