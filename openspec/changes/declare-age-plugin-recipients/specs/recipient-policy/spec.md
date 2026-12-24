## ADDED Requirements

### Requirement: A plugin recipient is accepted only for a declared plugin

A recipient of the form `age1<name>1…` SHALL be refused with `safix::recipient_kind_undeclared` unless `<name>` is the card plugin or a declared age plugin, wherever a recipient is taken: a person's or machine's recipient, a recovery recipient, a migration plan.
A declared plugin's recipient SHALL be refused as a person's or a machine's own recipient with `safix::hardware_recipient` unless the plugin is declared `interactive = false`.

#### Scenario: An undeclared plugin is named in the refusal

- **WHEN** `safix adduser carol <age1tpm1…> --yes` runs with no `tpm` plugin declared
- **THEN** it is refused with `safix::recipient_kind_undeclared`, naming `[age_plugins.tpm]`, and nothing is committed

#### Scenario: A non-interactive plugin may be a primary recipient

- **WHEN** `tpm` is declared `interactive = false` and `safix adduser carol <age1tpm1…> --yes` runs
- **THEN** carol is declared with that recipient

#### Scenario: An interactive plugin may not

- **WHEN** `tpm` is declared with `interactive = true` and the same command runs
- **THEN** it is refused with `safix::hardware_recipient`
