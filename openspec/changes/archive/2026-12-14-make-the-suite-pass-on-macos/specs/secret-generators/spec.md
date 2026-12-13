## MODIFIED Requirements

### Requirement: Generation refuses without a sandbox backend

When no sandbox backend is available, generation SHALL refuse before any fragment runs, naming the backend it looked for and what supplies it.
The refusal SHALL NOT be convertible into an unsandboxed run.
A run whose generators include no fragment SHALL NOT probe for a backend and SHALL NOT need nixpkgs.

#### Scenario: The refusal precedes every fragment

- **WHEN** generation starts on a machine where the platform's backend is unavailable
- **THEN** it refuses before the first fragment runs
- **AND** the refusal names the missing backend and its remedy

#### Scenario: An unsupported platform is told so

- **WHEN** generation starts on a platform with no backend at all
- **THEN** the refusal says the platform has no envelope
- **AND** nothing runs unsandboxed in its place

#### Scenario: A run with no fragment needs no envelope

- **WHEN** every generator in a run is typed, none is `command` or `x509_identity`, and none declares a validation fragment
- **THEN** the run mints on a machine with no backend and no nix
- **AND** a run that includes any fragment still probes once, before the first generator

#### Scenario: The probe asks the question a fragment asks

- **WHEN** the platform's backend runs but will not apply the envelope a fragment gets, as a macOS runner applies `(allow default)` and refuses the fragment's deny-by-default profile
- **THEN** generation refuses with `sandbox_unavailable` before the first fragment runs
- **AND** the probe's answer came from a command that does nothing, spawned through nix inside the validation fragment's own envelope, on linux and on darwin alike
