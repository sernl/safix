## ADDED Requirements

### Requirement: An installation is bounded and a stopped one keeps the previous generation

Every path that runs `safix install` SHALL stop it after `safix.installer.timeout` seconds, 300 by default, with `null` meaning no bound.
A stopped installation SHALL exit non-zero, print a line naming the option, and leave the store's symlink naming the generation it named before, or the new generation complete.

#### Scenario: A hung installation during a switch

- **WHEN** a NixOS host switches to a configuration whose installer does not finish within its bound
- **THEN** the installer unit fails, the switch reports the failure, and the journal names `safix.installer.timeout`
- **AND** the store's symlink and values are those of the previous generation

#### Scenario: The default bound is in every install script

- **WHEN** a NixOS or nix-darwin configuration is evaluated with the default options
- **THEN** its install script runs `safix install` under `timeout` with a 300-second bound
