## ADDED Requirements

### Requirement: A Linux hook that fails names the units left on old values

On Linux a restart or reload hook run through systemctl after publication SHALL run systemctl once for each unit, and SHALL attempt every named unit whatever an earlier one returned.
When any unit is not restarted or reloaded, the installer SHALL refuse with the post-publication hook refusal, stating that the new values are published and naming each such unit with its verb and with systemctl's exit status or the reason systemctl could not be run.

#### Scenario: A refused unit does not stop the rest

- **WHEN** systemctl refuses to restart one unit after the new values are published
- **THEN** every other named unit is still restarted or reloaded
- **AND** the installer refuses with the post-publication hook refusal, stating that the new values are published and naming that unit, its verb and systemctl's exit status

#### Scenario: A systemctl that cannot be run names every unit

- **WHEN** systemctl cannot be run at all after the new values are published
- **THEN** the installer refuses with the post-publication hook refusal, stating that the new values are published and naming every unit with its verb and the reason systemctl could not be run

#### Scenario: Units that took are not named

- **WHEN** some units are restarted or reloaded and others are not
- **THEN** the refusal names only the units that were not
