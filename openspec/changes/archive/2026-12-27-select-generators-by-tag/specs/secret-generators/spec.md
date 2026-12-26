## ADDED Requirements

### Requirement: Generators are selected by tag

A generator MAY carry tags, each a name matching `[a-z0-9][a-z0-9_-]*`, and `safix generate --tag <tag>` SHALL run exactly the person's generators carrying one of the named tags, in dependency order.
A tag SHALL NOT be part of the definition digest.

#### Scenario: A tag selects its generators alone

- **WHEN** two of three generators carry the tag `tls` and `safix generate --tag tls` runs
- **THEN** those two run and the third does not

#### Scenario: An unknown tag is refused

- **WHEN** `--tag` names a tag none of the person's generators carries
- **THEN** the run is refused with `safix::unknown_tag`, listing the tags that are carried
- **AND** nothing is written

#### Scenario: A malformed tag is refused at evaluation

- **WHEN** a generator carries a tag that is not a name
- **THEN** evaluation fails in the nix resolver and in the resolver built into `safix`, naming the generator and the tag

#### Scenario: Editing tags asks for no regeneration

- **WHEN** a generator's tags change and nothing else does
- **THEN** its definition digest is unchanged and `check` reports no drift
