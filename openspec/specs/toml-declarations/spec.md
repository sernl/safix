# toml-declarations Specification

## Purpose

The `safix.toml` declaration file: its vocabulary and refusals, how names and profiles map onto placements, how the runtime chooses it as a declaration source, the resolver that reads it without Nix, and that resolver's agreement with the Nix reference.

## Requirements

### Requirement: A declaration file declares users, entries, custody, storage, rotation, profiles and scopes

`safix.toml` SHALL accept `[project]`, `[users.<name>]`, `[storage]`, `[rotation.<policy>]`, `[profiles.<profile>]`, `[profiles.<profile>.defaults]` and `[scopes.<scope>]`, with snake_case keys.
`[project]` SHALL require `name` and `revision = "1.0"`.

#### Scenario: A project with no Nix declares a secret

- **WHEN** a repository holds only a `safix.toml` declaring one user with a recipient and `[profiles.default] API_KEY = { description = "API key" }`
- **THEN** `safix set api_key` encrypts the value into that user's audience file and `safix get api_key` prints it
- **AND** no `nix` program is invoked

#### Scenario: A revision other than 1.0 is refused

- **WHEN** `[project] revision = "2.0"`
- **THEN** the file is refused with `safix::declaration_invalid`, naming the field and the accepted value

### Requirement: Every field safix does not honour is refused by name

A field or table outside the accepted vocabulary SHALL be refused with `safix::declaration_field_refused`, naming the field, its table and the reason, and no field SHALL be ignored silently.
The refused set SHALL include secretspec's provider vocabulary and the surfaces only the nix half declares.

#### Scenario: A provider chain is refused

- **WHEN** a declaration sets `providers = ["keyring"]`, or the file has a `[providers]` or `[defaults]` table, or a declaration sets `ref` or `refs`
- **THEN** the file is refused with `safix::declaration_field_refused`
- **AND** the message states that safix is the store and names the declaration

#### Scenario: A nix-only surface is refused

- **WHEN** the file declares machines, services, groups, organizations, silos, `escrowed_to`, `managed_by`, `per_host`, `per_tag`, `vault`, a bridge or mirror, a hook, `extra_governed_files`, a declaration's `path`, or a script `generator`
- **THEN** the file is refused, naming the field and the reason it belongs to the nix half

#### Scenario: A field not built yet is refused

- **WHEN** a declaration sets `prompt`, a conversion `from` with `credentials` or `format`, an enabled `generate`, or the project sets `require_reason`
- **THEN** the file is refused naming the field, rather than accepting it and doing nothing

#### Scenario: An unknown field is refused

- **WHEN** a declaration carries a field no table defines
- **THEN** the file is refused naming that field, and nothing is evaluated or written

### Requirement: Custody is declared on each declaration

A declaration SHALL name its holders with `held_by` (optionally with `shared_with`) or with `carried_by` (optionally with `shared`).
With neither, a file that declares exactly one user SHALL give that user the declaration; a file that declares more SHALL refuse it with `safix::declaration_invalid`.
The resulting audience SHALL be the one the reference resolver derives from the equivalent `private`, `sharedWith`, `catalogue` and `carries` declarations.

#### Scenario: Sharing picks the shared file

- **WHEN** `DB_URL = { held_by = "alice", shared_with = ["ci"] }`
- **THEN** `db_url` is placed in the file of the audience `alice,ci`, readable by both recipients

#### Scenario: The sole user holds an undeclared holder's entry

- **WHEN** the file declares one user and a declaration names no holder
- **THEN** that user holds it

#### Scenario: Two users and no holder

- **WHEN** the file declares two users and a declaration names no holder
- **THEN** the file is refused naming `held_by` and `carried_by`

### Requirement: Keys normalize injectively to entry names and variables

A profile key SHALL be env-shaped (`[A-Z][A-Z0-9_]*`) or safix-shaped (`[a-z0-9][a-z0-9_-]*`), and any other key SHALL be refused.
Normalization SHALL map each key to one entry name in the catalogue's alphabet and one variable, injectively, and two keys reaching one entry name or one variable SHALL be refused with `safix::declaration_name_collision`.

#### Scenario: A safix-shaped key

- **WHEN** a declaration is keyed `db-url`
- **THEN** its entry name is `db-url` and its variable is `DB_URL`
- **AND** `variable = "NodeEnv"` on the same declaration makes its variable `NodeEnv`

#### Scenario: An env-shaped key

- **WHEN** a declaration is keyed `DATABASE_URL`
- **THEN** its entry name is `database_url` and its variable is `DATABASE_URL`

#### Scenario: A collision across the two forms

- **WHEN** one profile declares both `DB_URL` and `db_url`
- **THEN** the file is refused with `safix::declaration_name_collision`, naming both keys

#### Scenario: The profile separator is reserved

- **WHEN** a key is `db--url`
- **THEN** the file is refused, naming `--` as the separator between an entry and a profile

### Requirement: A profile's value is a placement of its own

The value of entry `e` in profile `default` SHALL live under the placement name `e`, and in any other profile `p` under `e--p`, in the file that placement's audience picks.
A non-default profile SHALL inherit every `[profiles.default]` declaration field by field unless its `defaults.inherit` is `false`, and a declaration's own field SHALL take precedence over an inherited one, which SHALL take precedence over the profile's `defaults`.

#### Scenario: Production holds its own value

- **WHEN** `[profiles.default] DB_URL = { description = "Database" }` and `[profiles.production]` is declared empty
- **THEN** `db_url` and `db_url--production` are two placements with two values
- **AND** `safix set --profile production db_url` writes `db_url--production`

#### Scenario: A profile narrows custody

- **WHEN** `[profiles.production] DB_URL = { shared_with = ["ci"] }` and the default declaration is held by `alice` alone
- **THEN** `db_url--production` is placed in the audience `alice,ci` and `db_url` stays in `alice`'s own file

#### Scenario: A standalone profile

- **WHEN** `[profiles.deploy.defaults] inherit = false` and `[profiles.deploy]` declares only `DEPLOY_TOKEN`
- **THEN** the `deploy` profile has one placement, `deploy_token--deploy`

### Requirement: A profile is selected by flag or environment

The command SHALL select the profile from `--profile <name>`, else `SAFIX_PROFILE`, else `default`.
A verb that takes an entry name SHALL resolve it to the selected profile's placement.
A profile the declarations do not declare SHALL be refused with `safix::unknown_profile`, listing the declared profiles.

#### Scenario: An undeclared profile

- **WHEN** `safix get --profile staging api_key` runs and no `staging` profile is declared
- **THEN** it refuses with `safix::unknown_profile`, listing the declared profiles

#### Scenario: A Nix consumer without profiles

- **WHEN** a flake consumer that sets no declaration file runs any verb with no profile selected
- **THEN** the selected profile is `default` and every placement name, file and key is unchanged

### Requirement: Inheritance across files stays inside the repository

`[project] extends` SHALL merge the named files in order, later sources winning, a shared ancestor applied once, a child declaration replacing the parent's for the same entry and profile, and a child scope replacing the parent's.
Every `extends` target SHALL resolve, after symlinks, inside the repository; a missing target, one outside the repository, or a cycle SHALL be refused with `safix::declaration_extends_unresolvable`.

#### Scenario: A diamond is applied once

- **WHEN** two parents extend one base and a child extends both parents
- **THEN** the base's declarations are merged once and the later parent wins where the two disagree

#### Scenario: A parent outside the repository

- **WHEN** `extends = ["../../elsewhere"]` resolves outside the repository root
- **THEN** the file is refused before any parent is read

### Requirement: The contract projects secretspec's fields once

The projection SHALL carry `safix.lib.contract`: the project, and per profile and entry the placement, holders, variable, description, effective requiredness, presence groups, default, type, generate, `as_path`, `composed`, `encoding` and `extract`, plus the named scopes.
A declaration whose value is derived (`composed`, or `extract` with `from`) SHALL have no placement.
With no declaration file in play, the contract SHALL be empty.

#### Scenario: Requiredness follows secretspec

- **WHEN** a declaration sets `default` and no `required`
- **THEN** the contract records it as not required

#### Scenario: A composed declaration stores nothing

- **WHEN** `DATABASE_URL = { composed = "postgres://${DB_USER}@host/app" }`
- **THEN** its contract entry has a null placement and no placement named `database_url` exists

#### Scenario: Invalid secretspec combinations are refused

- **WHEN** a declaration sets both `default` and `required = true`, or a `composed` template references an undeclared variable, or `extract.pointer` is not a JSON Pointer
- **THEN** the file is refused with `safix::declaration_invalid`, naming the declaration and the rule

### Requirement: The declaration source is chosen in a fixed order

The command SHALL use, first match winning: a `--entry` or `SAFIX_ENTRY` path ending in `.toml`, resolved without Nix; any other `--entry` path as a nix entry file; a `safix.toml` found from the working directory up to the repository root, resolved without Nix unless it sets `[project] resolver = "nix"`; the flake.
A `safix.toml` found below the repository root SHALL be refused with `safix::declaration_not_at_root`.

#### Scenario: A development-shell flake beside a declaration file

- **WHEN** the repository has a `flake.nix` that declares nothing for safix and a `safix.toml` at its root
- **THEN** the command resolves `safix.toml` without evaluating the flake

#### Scenario: The flake reads the file

- **WHEN** `safix.toml` sets `[project] resolver = "nix"`
- **THEN** the command evaluates the flake, as it does with no declaration file

#### Scenario: A repository with no declaration file

- **WHEN** no `safix.toml` exists and no entry file is named
- **THEN** the command evaluates the flake exactly as before this change

### Requirement: The two resolvers agree on every shared attribute

For every fixture in the agreement corpus, the JSON of every projection attribute the runtime reads SHALL be identical, after one canonicalization, whether the fixture is resolved by the Nix reference through `declarationFile` or without Nix; the policy text SHALL be byte-identical with no canonicalization.
Every refusal fixture SHALL be refused by both resolvers, and without Nix with the code the fixture names.

#### Scenario: A rendering difference turns the check red

- **WHEN** the Rust policy renderer's audience note differs from the reference by one character
- **THEN** the agreement check fails, naming the fixture and `policyText`

#### Scenario: A refusal only one side makes

- **WHEN** the Rust resolver accepts a refusal fixture the reference refuses
- **THEN** the refusal check fails, naming the fixture

### Requirement: Verbs that edit Nix declarations refuse without Nix

Under a declaration file resolved without Nix, `adduser`, `enroll`, `group`, `rotation set`, `rotation unset` and `upload`, and `generate` for a generator that runs in the sandbox envelope, SHALL refuse with `safix::needs_nix` before reading or writing anything.
The scaffolding verbs SHALL print the `safix.toml` lines that declare the same thing.

#### Scenario: adduser under a declaration file

- **WHEN** `safix adduser bob age1…` runs against a declaration file
- **THEN** it refuses with `safix::needs_nix`, prints a `[users.bob]` table with that recipient, and leaves the tree unchanged

#### Scenario: Other verbs need no Nix

- **WHEN** `set`, `get`, `edit`, `view`, `list`, `check`, `fix`, `keygen`, `identity`, `sync` or `audit` runs against a declaration file with `SAFIX_NIX` pointing at a program that fails on any invocation
- **THEN** the verb behaves as it does under a Nix source, and the failing program is never run
