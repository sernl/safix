## ADDED Requirements

### Requirement: A store may take the pushes of a run together

Where a store says that pushes of a run belong together, the run SHALL hand them to it at once, after every pull, and SHALL report the outcome the store gives for each mapping.
A store that says nothing SHALL be given each push by itself.

#### Scenario: One of several is refused

- **WHEN** a store takes three pushes together and refuses the second
- **THEN** the first and the third are reported as updated and the second as refused
