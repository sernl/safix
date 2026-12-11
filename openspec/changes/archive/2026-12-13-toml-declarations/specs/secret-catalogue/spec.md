## ADDED Requirements

### Requirement: A declaration file is a source of declarations

A `safix.toml` SHALL declare entries with the same fields and defaults as the catalogue and a user's private declarations, translated into them before resolution, so an entry declared in the file is resolved, placed and refused exactly as the equivalent nix declaration is.
A field the file cannot express SHALL be refused by name rather than defaulted.

#### Scenario: One entry, two spellings, one placement

- **WHEN** an entry is declared in `safix.toml` with `held_by = "alice"`, `format = "json"` and `rotation = "quarterly"`
- **THEN** its placement equals the placement of `users.alice.private.<name> = { format = "json"; rotation = "quarterly"; }` declared in nix, field for field

#### Scenario: The name alphabet still holds

- **WHEN** a declaration file's key normalizes to an entry name
- **THEN** the name lies in the alphabet the catalogue admits, so no declaration file can introduce a name the nix half would refuse
