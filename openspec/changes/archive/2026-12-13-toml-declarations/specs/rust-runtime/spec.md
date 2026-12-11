## MODIFIED Requirements

### Requirement: The evaluation seam is preserved

The command SHALL obtain placements, audiences, governed files, policy text and every other declaration it reads through one projection whose attribute names and shapes are the nix half's.
Under a nix source it SHALL evaluate them and SHALL NOT reimplement resolution, the type vocabulary, or the recipient policy renderer.
Under a declaration file resolved without nix it SHALL compute them for that file's subset only, and a check SHALL hold the result equal to the nix half's for the same file.

#### Scenario: What the runtime asks nix for

- **WHEN** the runtime needs a resolved placement, an audience, the governed file set, or the policy text, and the declaration source is a flake or a nix entry file
- **THEN** it obtains it by evaluating the declarations the consumer's flake carries, or, when an entry file was named through `--entry` or `SAFIX_ENTRY`, the declarations that file carries
- **AND** the request is the same one the shell runtime makes, using the same attribute path either way

#### Scenario: What the runtime computes, and what holds it

- **WHEN** the declaration source is a `safix.toml` resolved without nix
- **THEN** the runtime computes each attribute from that file alone, with the attribute's nix name and shape
- **AND** the agreement check compares that computation with the nix half's over the same file, attribute by attribute, so a divergence is a failing check rather than a silent second answer

#### Scenario: What the runtime does not compute

- **WHEN** the runtime's own code is searched for resolution, audience derivation or policy rendering outside the declaration-file resolver
- **THEN** none is found
- **AND** the declaration-file resolver covers no surface a `safix.toml` refuses, so every subject kind, scope adjustment, vault and mapping is still resolved by the nix half alone
