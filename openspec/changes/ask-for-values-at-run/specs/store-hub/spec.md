## ADDED Requirements

### Requirement: No store holds or receives an unstored entry

Both resolvers SHALL refuse a mapping of any target and a mirror's `names` item that names an entry declared `stored = false`, saying that the entry is not stored.
A mirror's glob or scope that selects one SHALL pass over it.

#### Scenario: A mapping names it

- **WHEN** a mapping's `safix.name` is `otp`, declared `stored = false`
- **THEN** resolution is refused, saying it is declared `stored = false`

#### Scenario: A glob selects it

- **WHEN** a mirror's `names` is `["*"]` and a user holds `token` beside the unstored `otp`
- **THEN** the mirror expands to a mapping of `token` alone
