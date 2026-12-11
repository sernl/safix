## ADDED Requirements

### Requirement: Reporting verbs take --json

`check`, `list`, `audit`, `sync` and `rotate --due --dry-run` SHALL accept `--json` anywhere in their own arguments, and SHALL then write their report as the JSON document the `machine-readable-output` capability defines.
A verb or form that defines no JSON report SHALL refuse `--json` with `safix::usage`; `rotate` without `--dry-run` is such a form.
Without `--json`, each of these verbs SHALL print and exit as it did before this flag existed.

#### Scenario: The flag's position does not matter

- **WHEN** `safix check --json alice` and `safix check alice --json` run over the same tree
- **THEN** both write the same `check/1` document

#### Scenario: A writing verb's outcome is reported

- **WHEN** `safix sync keepassxc --json` converges one mapping and finds a conflict on another
- **THEN** the `sync/1` document lists both mappings with their outcome words, the conflict has `fails` true, and the run exits non-zero as `sync` does

#### Scenario: A minting rotation takes no --json

- **WHEN** `safix rotate --due --json` runs without `--dry-run`
- **THEN** it refuses with `safix::usage` before anything is read, and nothing is minted

#### Scenario: A verb with no report takes no --json

- **WHEN** `safix get --json alice api-token` runs
- **THEN** it refuses with `safix::usage`, writes a `refusal/1` document to standard output, and decrypts nothing

### Requirement: check explains what each entry resolved to

`safix check --explain [<user>]` SHALL print, after the findings, one line per held entry naming its holder and name, whether a value is present, and whether a generator can mint it.
The line SHALL also say whether its definition has drifted, whether it is derived from a dependency written since, and whether its rotation deadline has passed.

#### Scenario: The account matches the findings

- **WHEN** `check --explain` runs over a tree where one entry is valueless and has a generator, and another is past its rotation deadline
- **THEN** the first entry's line reads valueless with a generator available, the second reads present and due
- **AND** the findings above name the same two entries

#### Scenario: A shared entry is explained for every carrier

- **WHEN** a shared entry carried by two people is past its deadline
- **THEN** the report holds one rotation finding, and the account marks the entry due on both carriers' lines

#### Scenario: Explaining changes neither the findings nor the exit status

- **WHEN** `check` and `check --explain` run over the same tree
- **THEN** both print the same findings and exit with the same status

### Requirement: check's explanation is derived from its findings and decrypts nothing

The account `check --explain` prints SHALL be derived from the same findings the report prints and from the placements, so the two cannot disagree, and SHALL decrypt nothing.
`--explain` together with `--json` SHALL be refused with `safix::usage`, because the JSON document already carries the same account as its `entries`.

#### Scenario: Explaining needs no identity

- **WHEN** `check --explain` runs over files the operator holds no identity for
- **THEN** every entry's line is printed and no ciphertext is opened

#### Scenario: Both flags together are refused

- **WHEN** `safix check --explain --json` runs
- **THEN** it refuses with `safix::usage` and writes a `refusal/1` document to standard output

### Requirement: rotate --due --dry-run lists what a rotation would mint

`safix rotate --due --dry-run [<user>]` SHALL list every entry past its deadline and, per holder, the generators `rotate --due` would run in the order it would run them.
It SHALL also list the typed entries with the `safix set` each needs.
It SHALL mint, stage, commit and prompt for nothing, SHALL exit zero as `rotate --due` does when nothing fails, and SHALL refuse `--yes` and `--allow-disk-staging` with `safix::usage`.

#### Scenario: The listing is the order a rotation would take

- **WHEN** `rotate --due --dry-run` runs over a tree where a due generated entry has a dependent generator
- **THEN** the listing names both generators in the plan's order
- **AND** a following `rotate --due --yes` runs exactly those generators in that order

#### Scenario: A dry run writes nothing

- **WHEN** `rotate --due --dry-run` runs
- **THEN** no file in the repository changes, no commit is made, and no staging directory is created

### Requirement: `schema` joins the closed subcommand set

`schema` SHALL be a subcommand listed by `safix -h`, named by the unknown-subcommand refusal, and documented in the command reference.
`safix schema` SHALL list the committed schema names, and `safix schema <name>` SHALL print one.

#### Scenario: The verb is enumerated

- **WHEN** `safix -h` is read, or an unknown subcommand is refused
- **THEN** `schema` is among the verbs named

#### Scenario: The verb needs no repository

- **WHEN** `safix schema refusal` runs in a directory that is not a repository and no `nix` is on the path
- **THEN** it prints the committed schema and exits zero
