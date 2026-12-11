## ADDED Requirements

### Requirement: The policy header names the declaration file when one is in play

When a declaration file contributes to the declarations, the generated policy's header SHALL name `safix.toml`'s `[users]` and `[profiles]` tables, together with any `flake.safix` declarations beside them, as its input.
When none does, the header SHALL be byte-identical to the header before this requirement.

#### Scenario: A project with no Nix

- **WHEN** `safix fix` writes `.sops.yaml` for a `safix.toml` resolved without nix
- **THEN** the header names `safix.toml` as the input and names no option the project does not have

#### Scenario: An existing consumer

- **WHEN** a flake consumer that sets no declaration file regenerates its policy
- **THEN** the committed `.sops.yaml` is unchanged byte for byte
