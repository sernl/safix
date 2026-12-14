## ADDED Requirements

### Requirement: A vault root named through a link is refused

A vault root named by `SAFIX_VAULT_ROOT` SHALL be refused with `safix::storage_path_unwalkable`, before anything is evaluated against the vault or written, when any component of the name is a symbolic link, naming the root as given, the link, and the path it resolves to.
A vault root named without a link SHALL be taken in its canonical form, so every path under it has one naming.
An empty `SAFIX_VAULT_ROOT` SHALL count as unset.

#### Scenario: A vault root named through a link is refused

- **WHEN** a vault is declared and `SAFIX_VAULT_ROOT` names its working tree through a symbolic link, as `/tmp/vault` does on macOS where it resolves to `/private/tmp/vault`
- **THEN** `list`, `get`, `set` and `check` exit non-zero with `safix::storage_path_unwalkable`, naming the root as given, the link, and the resolved path, and telling the operator to set `SAFIX_VAULT_ROOT` to that path
- **AND** neither the vault nor the declaration repository changes, and no value appears in the output

#### Scenario: The resolved path is accepted

- **WHEN** `SAFIX_VAULT_ROOT` names the same working tree by its resolved path
- **THEN** the vault root resolves as it does for any top-level repository

#### Scenario: A link inside the vault is still refused

- **WHEN** `SAFIX_VAULT_ROOT` names the vault without a link and the vault's `secrets` or `secrets/safix` is a link out of it
- **THEN** reads and writes through it are refused as the requirement "No verb reads or writes a stored path through a link or inside .git" says
