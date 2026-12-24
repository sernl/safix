## ADDED Requirements

### Requirement: Masking is declared on scopes and entries

A scope SHALL accept `redact` (boolean) and an entry SHALL accept `redact` (boolean), both resolvers SHALL read them, and the contract SHALL carry each entry's `redact`, `null` when unset, and the set of scopes declared `redact = true` as `redactedScopes`.
A profile's declaration SHALL inherit `redact` from the default profile's, and a scope of an extending file SHALL replace the setting of the scope it extends.

#### Scenario: The two resolvers agree on redact

- **WHEN** the `contract` fixture, which declares `redact` on an entry, overrides it in a profile and on two scopes, is resolved by the Rust and the nix resolver
- **THEN** both contracts carry the same `redact` per entry and the same `redactedScopes`

### Requirement: Masking is declared on a nix entry

A nix entry SHALL accept `redact` (null or boolean), carried on each of its placements, and `run` SHALL read it for an entry the contract does not cover, with the meaning `redact` has in `safix.toml`.
A nix declaration that sets no `redact` SHALL leave the contract empty, as it is without one.

#### Scenario: A nix entry is masked

- **WHEN** `flake.safix.users.alice.private.mail-password.redact = true` and `safix run --only mail-password -- <command>` prints the value
- **THEN** the output shows `[REDACTED]`, and with `redact = false` the same run under `--redact` shows the value
