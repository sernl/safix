## ADDED Requirements

### Requirement: A pending machine's installation refuses before it touches the store

The installer SHALL refuse with `safix::machine_pending` and a non-zero exit on a machine declared pending, as an activation script, a unit, a launchd job and a dry activation alike, before it creates, mounts or changes anything, so a previous generation stays installed.
It SHALL first print, each whole on a line of its own, the recipients of the identities the profile names, and the refusal SHALL name the declaration to change and `safix fix`.
Identity generation SHALL run before it.

#### Scenario: A pending host boots

- **WHEN** a pending host with `generateKey` and the installer unit boots for the first time
- **THEN** its key file exists, the unit is failed, and its journal holds the code and the recipient of that key
- **AND** a unit that requires the installer unit and is ordered after it is not started

#### Scenario: The host is enrolled

- **WHEN** the same host switches to a configuration whose files are encrypted to that recipient
- **THEN** the real value is installed and the unit that waited starts

#### Scenario: An enrolled host is marked pending again

- **WHEN** a host holding a generation switches to a pending configuration, installed by a unit or by a script
- **THEN** the switch exits non-zero and the generation and its values are as they were

### Requirement: A pending machine cannot hold a value its owner needs to get in

Evaluation SHALL refuse an entry of the `users`, `initrd` or `bootloader` phase on a pending machine, naming the entry, the machine and the two ways on: give the host an identity first, or withhold the entry.

#### Scenario: A password file on a pending machine

- **WHEN** an entry with `neededFor = "users"` resolves on a pending machine
- **THEN** evaluation fails naming the entry and the machine
