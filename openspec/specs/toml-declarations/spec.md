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
- **AND** the message states that safix is the store, names the declaration, and names `fallback` as what reads a mapped store

#### Scenario: A nix-only surface is refused

- **WHEN** the file declares machines, services, groups, organizations, silos, `escrowed_to`, `managed_by`, `per_host`, `per_tag`, `vault`, a bridge, a hook, `extra_governed_files`, a declaration's `path`, or a script `generator`
- **THEN** the file is refused, naming the field and the reason it belongs to the nix half

#### Scenario: A field not built yet is refused

- **WHEN** a declaration sets `credentials`, `type = "pkcs12"`, `from` with neither `extract` nor a conversion `type`, or `format = "pem"` or `"der"` without a conversion `type`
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
Without a declaration file it SHALL be what `flake.safix.delivery` declares.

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

### Requirement: A declaration file declares the age plugins its recipients may name

A `safix.toml` SHALL accept `[age_plugins.<name>]` tables with `interactive` (boolean, default true) and `generate` (array of strings), and both resolvers SHALL publish the same plugin set from it as `flake.safix.agePlugins` does.
A plugin name outside lower-case letters, digits, `+`, `.`, `_` and `-`, and the names `yubikey`, `pq`, `tag` and `tagpq`, SHALL be refused naming the table, never a value.
The editor schema SHALL describe the table and its two fields, and nothing the parser refuses.

#### Scenario: Both resolvers read the plugin table alike

- **WHEN** a `safix.toml` declares `[age_plugins.tpm]` with `interactive = false` and `generate = ["--generate", "--tpm-recipient"]`
- **THEN** the Rust resolver and the Nix resolver publish the same `agePlugins` record for `tpm`

#### Scenario: The card plugin cannot be redeclared

- **WHEN** a `safix.toml` declares `[age_plugins.yubikey]`
- **THEN** it is refused with `safix::declaration_invalid` naming `[age_plugins]`

### Requirement: The nix form declares delivery

`flake.safix.delivery.entries.<name>` SHALL accept `variable`, `description`, `required` (null, a boolean, or `{ atLeastOne; exactlyOne; }`), `asPath`, `redact`, `composed`, `encoding` and `extract` (`{ format; pointer; from; }`), and `flake.safix.delivery.scopes.<name>` SHALL accept `secrets` and `redact`.
The nix form SHALL be read and judged as `[profiles.default]` and `[scopes]` of a declaration file are, with a null project and each stored entry's holders the users who hold its placement.

#### Scenario: The two forms project one contract

- **WHEN** the `delivery` fixture's `module.nix` and its `safix.toml` declare the same users, custody, entries and scopes in the two forms
- **THEN** their contracts are byte for byte equal apart from `project`, and the Rust resolver's contract for the file equals the nix translator's

#### Scenario: Nothing declared, nothing projected

- **WHEN** a nix-form repository declares users and entries and nothing under `flake.safix.delivery`
- **THEN** its contract is the empty contract

#### Scenario: The nix form is refused where the file is

- **WHEN** a nix-form entry composes an undeclared variable, sets `composed` with `encoding`, names an unknown `encoding` or an `extract` with a bad format or pointer, reads `from` an undeclared entry, forms a cycle, declares a presence group of one member or of two modes, a malformed or colliding `variable` or key, or a scope that is empty or names an undeclared entry
- **THEN** evaluating the contract fails

#### Scenario: A flake's delivery reaches run

- **WHEN** the contract declares `mail-password` with `variable = "MAIL_SECRET"` and `redact = true`, and `safix run --only mail-password -- <command>` prints `$MAIL_SECRET`
- **THEN** the output shows `[REDACTED]`; with `redact = false` a `--redact --scope` run shows the value; and with `redact` unset a run of a scope declared `redact = true` shows `[REDACTED]`

### Requirement: The nix form refuses what has no declaration-file meaning

An entry of `flake.safix.delivery` that is stored and that no user holds a placement of SHALL be refused, an entry declared `stored = false` that a user holds a placement of SHALL be refused, an entry named `defaults` SHALL be refused, and any delivery declaration beside `flake.safix.declarationFile` SHALL be refused.

#### Scenario: A stored entry nobody holds

- **WHEN** `flake.safix.delivery.entries.unheld.description` is set and no user holds a placement named `unheld`
- **THEN** evaluating the contract fails

#### Scenario: An unstored entry somebody holds

- **WHEN** `flake.safix.delivery.entries.otp.stored = false` is set and a user holds a placement named `otp`
- **THEN** evaluating the contract fails

### Requirement: A declaration file declares store targets and mirrors

`safix.toml` SHALL accept `[keepassxc]`, `[pass]`, `[bitwarden]` and `[onepassword]` with `[<target>.mappings.<id>]`, and `[mirrors.<name>]`, with the fields of `flake.safix.<target>` and `flake.safix.mirrors` in snake case, except a mirror's `group`.
It SHALL accept a table under the word of every other registered store target, with that target's settings and mappings, the far side under the same word, and a leg of that word in `[mirrors.<name>]`.

#### Scenario: A project without nix syncs to pass

- **WHEN** a `safix.toml` declares `[pass]` with one mapping and a mirror selecting `deploy*` for alice, and `safix sync pass` runs with no `nix` program
- **THEN** the mapped entry and the selected entry are written to pass, the entry the glob leaves out is not, and no `nix` program is invoked

#### Scenario: An entry in the keyring and in pass

- **WHEN** a `safix.toml` maps one entry to `[secret-service]` and to `[pass]`, a mirror has a leg on each, and `safix sync` runs with no `nix` program
- **THEN** one run writes the entry and the mirrored entries to both stores, and the next run reports them unchanged

### Requirement: Both resolvers project declared store targets alike

Both resolvers SHALL project them into the same records the runtime reads, with every mirror expanded.
A mapping or an expansion a target's rules refuse SHALL be refused with `safix::declaration_invalid` when the file is resolved.

#### Scenario: Two mappings at one address

- **WHEN** two `[onepassword.mappings]` name the same vault and item
- **THEN** both resolvers refuse the file, and the built-in one with `safix::declaration_invalid`

### Requirement: Masking is declared on scopes and entries

A scope SHALL accept `redact` (boolean) and an entry SHALL accept `redact` (boolean), both resolvers SHALL read them, and the contract SHALL carry each entry's `redact`, `null` when unset, and the set of scopes declared `redact = true` as `redactedScopes`.
A profile's declaration SHALL inherit `redact` from the default profile's, and a scope of an extending file SHALL replace the setting of the scope it extends.

#### Scenario: The two resolvers agree on redact

- **WHEN** the `contract` fixture, which declares `redact` on an entry, overrides it in a profile and on two scopes, is resolved by the Rust and the nix resolver
- **THEN** both contracts carry the same `redact` per entry and the same `redactedScopes`

### Requirement: A declaration says whether its value is asked for and whether it is stored

A declaration SHALL accept `prompt`, a boolean or a table of `type` (`hidden`, `line`, `multiline` or `multiline-hidden`) and `description`, and `stored`, a boolean.
Both SHALL be inherited by profiles and extending files as other fields are, and each SHALL be projected into the contract only where it is declared to something other than its default.
Both resolvers SHALL project a declaration with `stored = false` into the contract and into no placement, audience, policy rule or generation plan.

#### Scenario: Neither is declared

- **WHEN** a repository declares neither field
- **THEN** every projection is byte for byte what it was before the fields existed

#### Scenario: A profile takes a setting back

- **WHEN** `default` declares `deploy-password` with `prompt = true` and `otp` with `stored = false`, and a profile sets `prompt = false` on the one and `stored = true` on the other
- **THEN** under that profile a run asks for neither, and `otp` has a placement

### Requirement: The nix form declares prompts and unstored entries

`flake.safix.delivery.entries.<name>` SHALL accept `prompt`, null or a boolean, or `{ type; description; }` beside `stored = false`, and `stored`, null or a boolean.
A stored entry's prompt type SHALL be declared by its generator's persisted prompt.

#### Scenario: The two forms agree

- **WHEN** the `asked-delivery` fixture's `module.nix` and its `safix.toml` declare the same entries in the two forms
- **THEN** their contracts are byte for byte equal apart from `project`

### Requirement: A declaration that contradicts its prompt or its storage is refused

Both resolvers SHALL refuse, with `safix::declaration_invalid` naming the declaration and the field, `stored = false` with `default`, `generate`, `prompt = false`, `rotation` or any custody or storage field; `prompt` on a stored declaration with `default` or `generate` or that is not required; either field on a declaration that is `composed` or reads `from` another; an unknown prompt type; and a generator's `files` entry that is itself asked for.

#### Scenario: An unstored entry with recipients

- **WHEN** a declaration sets `stored = false` with `shared_with = ["bob"]`
- **THEN** both resolvers refuse the file

#### Scenario: A prompt nothing waits for

- **WHEN** a stored declaration sets `prompt = true` with `required = false`
- **THEN** both resolvers refuse the file

### Requirement: A declaration converts another's certificate or key

A declaration MAY set `type` to `x509_certificate`, `x509_certificate_chain`, `x509_issuer_chain` or `pkcs8_private_key`, with `from` naming the declaration it reads and `format` as `pem`, the default, or `der`.
It SHALL be derived, and judged after profiles are merged.
`format` SHALL be the encoding only beside a conversion `type`, and the ciphertext format everywhere else.

#### Scenario: A certificate is declared as DER

- **WHEN** a declaration sets `type = "x509_certificate"`, `from = "TLS"`, `format = "der"` and `as_path = true`
- **THEN** its contract entry has a null placement and `conversion` naming the type, `der` and `tls`

#### Scenario: The ciphertext format keeps its meaning

- **WHEN** `TLS` is stored with `format = "binary"` and another declaration converts it with `format = "pem"`
- **THEN** `TLS` is placed as a binary document and the other declaration is placed nowhere

#### Scenario: DER bound for a variable is refused

- **WHEN** a conversion sets `format = "der"` and not `as_path = true`
- **THEN** the file is refused with `safix::declaration_invalid`, naming `as_path`

#### Scenario: A conversion that cannot be read is refused

- **WHEN** a conversion sets no `from`, a ciphertext `format`, a chain type with `der`, `encoding`, `extract`, `composed`, `default`, `generate` or a custody or storage field, or reads from an undeclared declaration, from another conversion or from an `x509_identity`
- **THEN** the file is refused with `safix::declaration_invalid`, naming the declaration and the rule

### Requirement: Both resolvers project one conversion

The contract entry of a converting declaration SHALL carry `conversion`, its type, format and source, and no other entry SHALL carry that field.
Both resolvers SHALL project the same conversion and refuse the same misuse.

#### Scenario: Nothing declared, nothing changed

- **WHEN** a repository declares no conversion
- **THEN** its projection has no `conversion` field and is what it was without this capability

### Requirement: The nix form declares conversions

`flake.safix.delivery.entries.<name>` SHALL accept `type`, `from` and `format` with the meaning they have in a declaration file.

#### Scenario: The two forms project one conversion

- **WHEN** the `guide-key-formats` and `delivery` fixtures declare the same conversions in `module.nix` and `safix.toml`
- **THEN** their contracts are byte for byte equal apart from `project`

#### Scenario: What the nix form declares elsewhere is refused here

- **WHEN** a nix-form delivery entry sets a `type` that converts nothing, a ciphertext `format`, or `from` beside `extract`
- **THEN** evaluating the contract fails, naming where that belongs

### Requirement: An entry declares the mapped stores it falls back on

An entry SHALL accept `fallback`, a list of store target words in order, in `safix.toml` and in the nix form, with one meaning in both.
Both resolvers SHALL project, on each placement of the entry, each target and the one mapping of it, declared or mirrored, that covers the same stored value in a mode that reads the store.
An entry declaring none, or an empty list, SHALL project the placement it projected before this field existed.

#### Scenario: Both forms

- **WHEN** one fleet is declared in `safix.toml` and as `flake.safix` options, with fallbacks through hand-written and mirrored mappings
- **THEN** the two project the same placements, and the two resolvers agree on the first

### Requirement: A fallback that could not be read as declared is refused

Both resolvers SHALL refuse with `safix::declaration_invalid` a word that is no store target, a store that cannot tell a missing item from a withheld one, a store where the repository alone decides who is sent the operator's session, a store named twice, a store with no mapping of the entry that reads it or with several, and a `fallback` on an entry that is generated, an intermediary, derived or not stored.

#### Scenario: A mapping that never reads the store

- **WHEN** `fallback = ["pass"]` and the only pass mapping of the entry is `safix-to-pass` or `backup`
- **THEN** the declarations are refused, naming the mapping and its mode

#### Scenario: Beside a prompt

- **WHEN** an entry declares `fallback` with `prompt = true`, with a `prompt` table, or with `stored = false`
- **THEN** the first is accepted, and the other two are refused, the table being a generator and an unstored entry having nothing a mapping could address

#### Scenario: A store that hides what it withholds

- **WHEN** `fallback = ["bitwarden"]`
- **THEN** the declarations are refused, saying why bitwarden's answer cannot be relied on

#### Scenario: A store whose destination nothing confirms

- **WHEN** `fallback` names `sops-file`, whose header names the key services sops contacts, or `gitlab`, whose declared address receives the operator's token
- **THEN** the declarations are refused, saying so

#### Scenario: A profile's entry

- **WHEN** profile `production` inherits an entry whose `fallback` names pass and no pass mapping covers its own placement
- **THEN** the declarations are refused, and `fallback = []` in the profile is accepted

#### Scenario: A value per carrier

- **WHEN** an entry is carried by alice and bob, each with their own value, and only alice's is mapped
- **THEN** the declarations are refused, naming bob's
