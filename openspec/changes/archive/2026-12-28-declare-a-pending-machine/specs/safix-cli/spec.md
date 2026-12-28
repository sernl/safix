## ADDED Requirements

### Requirement: The command says what a pending machine cannot read

`safix check` SHALL report each machine declared pending as `safix::check::machine_pending`, in prose and in its JSON document, listing every file whose audience names it, and SHALL exit non-zero while one stands.
A write that lands in such a file SHALL succeed and SHALL name the machine and say that `safix fix` admits it once its recipient is declared.

#### Scenario: A value set before enrolment

- **WHEN** `safix set alice api-token` writes a file shared with the pending machine web
- **THEN** the value is encrypted to alice, and the run says that web cannot read it yet
- **AND** `safix check` reports web and the file, and exits 1

#### Scenario: The machine is enrolled

- **WHEN** web's recipient is declared, `pending` is removed and `safix fix` runs
- **THEN** web's identity opens the file, the value is unchanged, and `check` no longer reports web
