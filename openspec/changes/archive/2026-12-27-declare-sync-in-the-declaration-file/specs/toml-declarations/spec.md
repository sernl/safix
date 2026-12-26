## ADDED Requirements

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

- **WHEN** a declaration sets `prompt`, a conversion `from` with `credentials` or `format`, an enabled `generate`, or the project sets `require_reason`
- **THEN** the file is refused naming the field, rather than accepting it and doing nothing

#### Scenario: An unknown field is refused

- **WHEN** a declaration carries a field no table defines
- **THEN** the file is refused naming that field, and nothing is evaluated or written
