# toml-declarations delta

## MODIFIED Requirements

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

## ADDED Requirements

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
