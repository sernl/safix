## ADDED Requirements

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
