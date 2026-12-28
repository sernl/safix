# secret-consumption

## MODIFIED Requirements

### Requirement: Finix hosts consume safix at system scope

The package SHALL publish a Finix consumption module under both `finixModules.safix` and `finixModules.default`, installing through activation steps alone, and SHALL refuse at evaluation what Finix cannot honour: service hooks, the initrd phase and the bootloader phase.

#### Scenario: A Finix host installs its phases in order

- **WHEN** a Finix host boots with a users-phase entry read as an account's password, an activation-phase entry read by an activation step, and a services-phase entry with an owner
- **THEN** the account's password is the users-phase value, the step read the activation-phase value, and the services-phase value is installed with its owner

#### Scenario: A hook is refused

- **WHEN** a Finix configuration names `restartUnits` on an entry
- **THEN** evaluation fails naming the entry
