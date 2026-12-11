## MODIFIED Requirements

### Requirement: The policy header names the declaration file when one is in play

When a declaration file contributes to the declarations, the generated policy's header SHALL name `safix.toml`'s `[users]` and `[profiles]` tables, together with any `flake.safix` declarations beside them, as its input.
When none does, the header SHALL name the `flake.safix` options as its input and no table of a declaration file, and SHALL otherwise be byte-identical to the header a declaration file gets.

#### Scenario: A project with no Nix

- **WHEN** `safix fix` writes `.sops.yaml` for a `safix.toml` resolved without nix
- **THEN** the header names `safix.toml` as the input and names no option the project does not have

#### Scenario: An existing consumer

- **WHEN** a flake consumer that sets no declaration file regenerates its policy
- **THEN** the header names `flake.safix.users` and `flake.safix.catalogue` as its input
- **AND** it names no table of `safix.toml`

## ADDED Requirements

### Requirement: The policy header describes the rules the file carries

The header SHALL describe the rules the same file carries: a policy whose every rule is a directory-wildcard keyed YAML rule, naming no PGP recipient, SHALL explain the directory wildcard, and any other policy SHALL say which documents use the wildcard, which use exact file rules, and what a raw `.age` rule does and does not declare.
The Nix resolver and the resolver built into `safix` SHALL render the header byte for byte alike, for either kind of policy.

#### Scenario: A keyed YAML policy explains the directory wildcard

- **WHEN** a policy holds only directory-wildcard keyed YAML rules and no PGP recipient
- **THEN** its header says that every pattern ends in a literal `\.yaml$`
- **AND** it says a file placed beside a person's secrets rides the same custody instead of being stranded with no rule

#### Scenario: Any other policy describes no wildcard it lacks

- **WHEN** a policy holds a rule for a format other than keyed YAML, or a PGP recipient
- **THEN** its header says that only ordinary keyed YAML uses the directory wildcard and that other documents use exact file rules
- **AND** it says that raw `.age` rules declare recipients for the safix driver, not SOPS operations, and that raw age has no verifiable recipient roster
- **AND** it carries no sentence saying a file placed beside a person's secrets rides the same custody

#### Scenario: Both resolvers render one header

- **WHEN** the same declarations are resolved by the Nix resolver and by the resolver built into `safix`
- **THEN** the two policies' headers are byte-identical, for a keyed YAML policy and for any other

### Requirement: The header's anchoring section is headed by what it holds

The section of the header that explains why every path rule is anchored SHALL be headed by what the section holds, that path rules stay anchored at both ends, rather than by a claim about its own importance.

#### Scenario: The anchoring section says what it holds

- **WHEN** any policy is rendered
- **THEN** the section on anchoring is headed "path rules stay anchored at both ends"
- **AND** it opens by saying that every rule is anchored at both ends and that each end guards against a different failure

### Requirement: A difference in the header alone converges in one fix without re-encryption

When the committed policy differs from the generated one only in comment lines, `check` SHALL report the policy as drifted and name `safix fix` as the remedy, and no other verb SHALL refuse because of the difference.
`fix` SHALL then write the generated policy in one run, changing only comment lines, and SHALL rewrite no ciphertext, because no creation rule and no recipient changed.

#### Scenario: A policy written by 0.4.0

- **WHEN** a repository's committed policy carries the header 0.4.0 wrote and the creation rules the current declarations imply
- **THEN** `check` reports that `.sops.yaml` differs from the policy the declarations imply, naming `safix fix`
- **AND** `set`, `get` and `list` succeed under it as they did before

#### Scenario: One fix converges it

- **WHEN** `safix fix` runs on that repository
- **THEN** `.sops.yaml` equals the generated policy
- **AND** every line of it that is not a comment is byte-identical to the committed file's
- **AND** no ciphertext file changes
- **AND** a second `check` reports no policy drift
