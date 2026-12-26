## MODIFIED Requirements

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

## ADDED Requirements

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

A stored entry of `flake.safix.delivery` that no user holds a placement of SHALL be refused, an entry named `defaults` SHALL be refused, and any delivery declaration beside `flake.safix.declarationFile` SHALL be refused.

#### Scenario: A stored entry nobody holds

- **WHEN** `flake.safix.delivery.entries.unheld.description` is set and no user holds a placement named `unheld`
- **THEN** evaluating the contract fails
