# macos-keychain-sync Specification

## Purpose

How generic password items of a macOS keychain are kept in step with safix entries through `security`, without a value in an argument vector and without unlocking anything.

## Requirements

### Requirement: A keychain mapping converges one generic password item

safix SHALL converge each mapping declared under `flake.safix.macosKeychain.mappings` with the item its service and account name in the declared keychain file, in the declared mode.
Every read SHALL name the keychain file, so an item in another keychain is never answered with.
No mode SHALL delete an item, and safix SHALL NOT unlock a keychain.

#### Scenario: A push stores any bytes

- **WHEN** a push writes a value with line breaks, quotes and bytes outside ASCII
- **THEN** reading the item back gives the same bytes

#### Scenario: The keychain is locked

- **WHEN** `security` reports that the item cannot be read
- **THEN** the mapping is refused naming `security unlock-keychain`, and nothing is written

### Requirement: A value reaches security on standard input

A value SHALL reach `security` only as part of a command on the standard input of `security -i`, and SHALL NOT appear in an argument vector or an environment variable.
A value whose command is longer than `security` reads whole SHALL be refused before `security` is started.

#### Scenario: A push

- **WHEN** a push writes a value
- **THEN** the writing process's only argument is `-i`

#### Scenario: The value is too long

- **WHEN** a value of 2100 bytes is pushed
- **THEN** the mapping is refused, and no part of the value is run as a command

### Requirement: An item under another label is refused

Where the service and account are taken by an item whose label is not the mapping's, a write SHALL be refused naming the `label` option, and the item SHALL stay as it was.

#### Scenario: Another label

- **WHEN** an item made by hand is labelled `Grafana` and the mapping declares no label
- **THEN** the mapping is refused naming `macosKeychain.label`
