## ADDED Requirements

### Requirement: A declaration converts another's certificate or key

A declaration MAY set `type` to `x509_certificate`, `x509_certificate_chain`, `x509_issuer_chain` or `pkcs8_private_key` with `from` naming the declaration it reads, and `format` as `pem`, the default, or `der`.
Such a declaration SHALL be derived, and SHALL be judged after profiles are merged.
`format` SHALL be read as the encoding only beside a conversion `type`, and as the ciphertext format everywhere else.
Both resolvers SHALL project the same conversion and refuse the same misuse, and a repository declaring none SHALL project what it did without this capability.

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

#### Scenario: A field with no meaning here is refused

- **WHEN** a declaration sets `prompt`, `credentials`, `type = "pkcs12"`, `from` with neither `extract` nor a conversion `type`, or `format = "pem"` or `"der"` without a conversion `type`
- **THEN** the file is refused naming the field, rather than accepting it and doing nothing

#### Scenario: An unknown field is refused

- **WHEN** a declaration carries a field no table defines
- **THEN** the file is refused naming that field, and nothing is evaluated or written

### Requirement: The contract projects secretspec's fields once

The projection SHALL carry `safix.lib.contract`: the project, and per profile and entry the placement, holders, variable, description, effective requiredness, presence groups, default, type, generate, `as_path`, `composed`, `encoding` and `extract`, plus the named scopes.
A declaration whose value is derived (`composed`, `extract` with `from`, or a conversion `type`) SHALL have no placement.
An entry with a conversion `type` SHALL also carry `conversion`, its type, format and source; every other entry SHALL carry no such field.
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

### Requirement: The nix form declares delivery

`flake.safix.delivery.entries.<name>` SHALL accept `variable`, `description`, `required` (null, a boolean, or `{ atLeastOne; exactlyOne; }`), `asPath`, `redact`, `composed`, `encoding`, `extract` (`{ format; pointer; from; }`), and `type`, `from` and `format` for a conversion, and `flake.safix.delivery.scopes.<name>` SHALL accept `secrets` and `redact`.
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

#### Scenario: What the nix form declares elsewhere is refused here

- **WHEN** a nix-form delivery entry sets a `type` that converts nothing, a ciphertext `format`, or `from` beside `extract`
- **THEN** evaluating the contract fails, naming where that belongs
