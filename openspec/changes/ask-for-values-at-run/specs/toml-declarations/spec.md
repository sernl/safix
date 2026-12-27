## MODIFIED Requirements

### Requirement: Every field safix does not honour is refused by name

A field or table outside the accepted vocabulary SHALL be refused with `safix::declaration_field_refused`, naming the field, its table and the reason, and no field SHALL be ignored silently.
The refused set SHALL include secretspec's provider vocabulary and the surfaces only the nix half declares.

#### Scenario: A provider chain is refused

- **WHEN** a declaration sets `providers = ["keyring"]`, or the file has a `[providers]` or `[defaults]` table, or a declaration sets `ref` or `refs`
- **THEN** the file is refused with `safix::declaration_field_refused`
- **AND** the message states that safix is the store and names the declaration

#### Scenario: A nix-only surface is refused

- **WHEN** the file declares machines, services, groups, organizations, silos, `escrowed_to`, `managed_by`, `per_host`, `per_tag`, `vault`, a bridge, a hook, `extra_governed_files`, a declaration's `path`, or a script `generator`
- **THEN** the file is refused, naming the field and the reason it belongs to the nix half

#### Scenario: A field not built yet is refused

- **WHEN** a declaration sets a conversion `from` with `credentials` or `format`, an enabled `generate`, or the project sets `require_reason`
- **THEN** the file is refused naming the field, rather than accepting it and doing nothing

#### Scenario: An unknown field is refused

- **WHEN** a declaration carries a field no table defines
- **THEN** the file is refused naming that field, and nothing is evaluated or written

### Requirement: The nix form declares delivery

`flake.safix.delivery.entries.<name>` SHALL accept `variable`, `description`, `required` (null, a boolean, or `{ atLeastOne; exactlyOne; }`), `asPath`, `redact`, `composed`, `encoding`, `extract` (`{ format; pointer; from; }`), `prompt` (null, a boolean, or `{ type; description; }` beside `stored = false`) and `stored`, and `flake.safix.delivery.scopes.<name>` SHALL accept `secrets` and `redact`.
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

## ADDED Requirements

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

### Requirement: A declaration that contradicts its prompt or its storage is refused

Both resolvers SHALL refuse, with `safix::declaration_invalid` naming the declaration and the field, `stored = false` with `default`, `generate`, `prompt = false`, `rotation` or any custody or storage field; `prompt` on a stored declaration with `default` or `generate` or that is not required; either field on a declaration that is `composed` or reads `from` another; an unknown prompt type; and a generator's `files` entry that is itself asked for.

#### Scenario: An unstored entry with recipients

- **WHEN** a declaration sets `stored = false` with `shared_with = ["bob"]`
- **THEN** both resolvers refuse the file

#### Scenario: A prompt nothing waits for

- **WHEN** a stored declaration sets `prompt = true` with `required = false`
- **THEN** both resolvers refuse the file
