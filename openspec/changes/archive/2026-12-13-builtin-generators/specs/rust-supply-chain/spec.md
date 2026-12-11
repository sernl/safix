## ADDED Requirements

### Requirement: The runtime's randomness comes from one named dependency

The library SHALL obtain random bytes through exactly one dependency, named in the workspace manifest with the reason it was chosen, and SHALL contain no other source of randomness and no pseudo-random generator seeded from it.

#### Scenario: One source in the graph

- **WHEN** the library's normal dependency graph is listed
- **THEN** exactly one crate supplies operating-system randomness to library code
- **AND** the manifest comment beside it states why it was preferred to the alternatives the design records

#### Scenario: Promotion is a decision rather than a lock update

- **WHEN** a dependency already in the locked graph only for development becomes a runtime dependency
- **THEN** the change that does it records the licence, the crates it brings into the runtime closure and the rejected alternatives
- **AND** the offline dependency check passes without a new entry in the allowed-licence list

### Requirement: Vendored data carries its source, licence and digest

Data compiled into the library from outside the repository SHALL sit beside a record naming its source, the revision it was taken from, its licence and its SHA-256, and a test SHALL hold the data to that digest.

#### Scenario: The word list is pinned

- **WHEN** the vendored BIP-39 English word list is changed by one byte
- **THEN** the library's tests fail naming the file and the expected digest

#### Scenario: The licence is one the repository allows

- **WHEN** a vendored file's licence is read
- **THEN** it is in the allowed-licence set the dependency check enforces for crates
