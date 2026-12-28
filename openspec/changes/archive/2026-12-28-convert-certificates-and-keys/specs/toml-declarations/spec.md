## ADDED Requirements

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
