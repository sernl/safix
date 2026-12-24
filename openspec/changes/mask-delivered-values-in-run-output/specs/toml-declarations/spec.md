## ADDED Requirements

### Requirement: Masking is declared on scopes and entries

A scope SHALL accept `redact` (boolean) and an entry SHALL accept `redact` (boolean), both resolvers SHALL read them, and the contract SHALL carry each entry's `redact`, `null` when unset, and the set of scopes declared `redact = true` as `redactedScopes`.
A profile's declaration SHALL inherit `redact` from the default profile's, and a scope of an extending file SHALL replace the setting of the scope it extends.

#### Scenario: The two resolvers agree on redact

- **WHEN** the `contract` fixture, which declares `redact` on an entry, overrides it in a profile and on two scopes, is resolved by the Rust and the nix resolver
- **THEN** both contracts carry the same `redact` per entry and the same `redactedScopes`
