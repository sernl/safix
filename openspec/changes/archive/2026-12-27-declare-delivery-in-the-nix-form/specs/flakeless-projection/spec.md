## MODIFIED Requirements

### Requirement: The projection reads a declaration file through one option

`flake.safix.declarationFile` SHALL accept null or a path to a `safix.toml`, and when set SHALL translate the file into ordinary `flake.safix.*` definitions that merge with any others, under flake-parts and under `mkVault` alike.
A declaration that also appears in a nix module SHALL be a module-system conflict, as any two definitions of one option are.

#### Scenario: mkVault reads the file

- **WHEN** `mkVault { modules = [ { flake.safix.declarationFile = ./safix.toml; } ]; root = ./.; }` is evaluated
- **THEN** every attribute the command reads resolves from the file's declarations
- **AND** the value equals what a flake-parts consumer setting the same option gets, field for field

#### Scenario: A file beside nix declarations

- **WHEN** a consumer sets `declarationFile` and also declares a machine in a nix module
- **THEN** the projection holds both, and a `safix.toml` user may grant an entry to that machine through `shared_with`

#### Scenario: No file, no change

- **WHEN** `declarationFile` is unset
- **THEN** every attribute is the value it was before the option existed, and `safix.lib.contract` is what `flake.safix.delivery` declares, empty when it declares nothing
