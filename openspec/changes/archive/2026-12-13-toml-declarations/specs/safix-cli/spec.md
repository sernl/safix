## ADDED Requirements

### Requirement: An entry file may be a declaration file

When `--entry` or `SAFIX_ENTRY` names a file whose name ends in `.toml`, the declarations SHALL be that `safix.toml`, resolved without nix, and the rest of the global entry file requirement SHALL apply to it unchanged.
Any other entry file SHALL remain a plain nix file.

#### Scenario: An entry naming a declaration file

- **WHEN** `--entry ./safix.toml` is given
- **THEN** the declarations are that file, resolved without nix, and no `nix` program is invoked
- **AND** the repository root is still the one git reports, and a declaration file that is not at that root is refused with `safix::declaration_not_at_root`

#### Scenario: A nix entry file is unchanged

- **WHEN** `--entry ./entry.nix` is given
- **THEN** every evaluation targets `nix eval --file ./entry.nix <attribute>`, as before

### Requirement: check judges requiredness and presence groups per profile

`check` SHALL report a missing value as failing only for a required placement, and as a non-failing finding, saying whether a default covers it, for an optional or defaulted one.
It SHALL report a presence group as failing when an `at_least_one` group has no member present or an `exactly_one` group has other than one, naming the profile, the group and its members.
With no declaration file, every placement SHALL be required and the report SHALL be what it was before this requirement.

#### Scenario: An optional value is absent

- **WHEN** a declaration sets `default = "redis://localhost"` and no value is stored
- **THEN** `check` reports the entry as valueless and covered by its default, and exits zero for that finding

#### Scenario: Neither member of a group is present

- **WHEN** `PASSWORD` and `TOKEN` share `required = { at_least_one = "auth" }` and neither has a value in profile `production`
- **THEN** `check` fails, naming `production`, `auth`, and both members

#### Scenario: Presence is judged without decrypting

- **WHEN** `check` judges a presence group
- **THEN** it reads which keys each document holds and decrypts no value

### Requirement: An explicitly selected profile narrows the reports

When `--profile` or `SAFIX_PROFILE` selects a profile, `list` and `check` SHALL report only that profile's placements; when neither does, they SHALL report every placement of every profile.

#### Scenario: Checking one environment

- **WHEN** `safix check --profile production` runs
- **THEN** every finding concerns a placement of the `production` profile, and the exit status reflects those findings alone

#### Scenario: Checking everything

- **WHEN** `safix check` runs with no profile selected
- **THEN** it reports findings for every profile's placements
