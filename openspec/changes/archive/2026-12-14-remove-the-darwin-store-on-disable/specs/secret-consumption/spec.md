## ADDED Requirements

### Requirement: A disabled nix-darwin profile removes what an enabled one installed

While the nix-darwin module is imported with `safix.enable = false`, every activation SHALL delete the host identity copy and every generation in the store, unmount and remove the store, and remove the `/run/safix` link, the installer's launchd job and its log.
When the store cannot be unmounted, it SHALL be left empty and the command that finishes the removal SHALL be printed.

#### Scenario: Disabling the module on a Mac that ran it

- **WHEN** a host that ran the installer activates with `safix.enable = false`
- **THEN** `age-keys.txt` is deleted before the unmount is attempted
- **AND** the link, the job and the log are gone afterwards

#### Scenario: An enabled host carries no removal

- **WHEN** the module is enabled
- **THEN** its activation contains none of the removal
