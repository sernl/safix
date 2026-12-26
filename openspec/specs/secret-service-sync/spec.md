# secret-service-sync Specification

## Purpose

How items of the desktop keyring are kept in step with safix entries through `secret-tool`, with each address naming one item and a locked, ambiguous or absent keyring refused before anything is written.

## Requirements

### Requirement: A Secret Service mapping is declared by attributes and converged through secret-tool

safix SHALL converge each mapping declared under `flake.safix.secretService.mappings` with the one Secret Service item its attributes name, through libsecret's `secret-tool`, in the declared mode: `safix-to-secret-service`, `secret-service-to-safix`, `two-way` or `backup`.
`safix audit secret-service` SHALL compare without writing either side.

#### Scenario: A push stores the value

- **WHEN** a `safix-to-secret-service` mapping names the attributes `service=grafana account=alice` and the keyring holds no such item
- **THEN** `safix sync secret-service` leaves one item carrying exactly those attributes and the declared label, holding safix's value byte for byte
- **AND** a second run reports the mapping unchanged and writes nothing

#### Scenario: A pull reads the item

- **WHEN** a `secret-service-to-safix` mapping's item holds a value
- **THEN** `safix sync secret-service` writes that value into the safix entry through the write path a hand-set value takes

#### Scenario: A backup never overwrites

- **WHEN** a `backup` mapping's item holds a value different from safix's
- **THEN** the item is left as it was

### Requirement: A value travels only on standard input and standard output

A value SHALL reach `secret-tool` only on its standard input and leave it only on its standard output, and SHALL NOT appear in any argument vector or environment variable of any process safix starts.
Every item written SHALL be read back, and refused where the keyring gives back anything else.
A mapping SHALL NOT carry a field, and a declared field SHALL be refused at evaluation and at run time.

#### Scenario: The value is in no argument vector

- **WHEN** a push writes a value
- **THEN** no argument vector of any `secret-tool` invocation contains it

#### Scenario: A field is refused

- **WHEN** a mapping declares `username`
- **THEN** evaluation refuses the declaration, and a run reaching the mapping anyway refuses it and writes nothing

### Requirement: Ambiguous, wider, locked and absent states are refused without writing

A run SHALL refuse, and write nothing for, a mapping whose attributes match more than one item, a write over an item carrying attributes the mapping does not declare, and an item in a locked collection.
The refusal of a locked collection SHALL name `secret-tool search --unlock` with the mapping's attributes, and safix SHALL NOT unlock a keyring or hold its password.

#### Scenario: Two items match

- **WHEN** two items carry the declared attributes
- **THEN** the mapping is refused naming how many items matched, and neither item changes

#### Scenario: The item carries more attributes

- **WHEN** a push would write over an item that also carries an attribute the mapping does not declare
- **THEN** the mapping is refused naming that attribute, and the keyring still holds one item at the address

#### Scenario: The keyring is locked

- **WHEN** the collection holding the item is locked
- **THEN** the mapping is refused naming the unlock command, and nothing is written

### Requirement: A session without a Secret Service is refused within a bound

Every run SHALL open with one `secret-tool` question naming no item and SHALL refuse the whole run before any mapping is read when that question fails or has not answered within 10 seconds.

#### Scenario: No service owns the name

- **WHEN** the session bus has no Secret Service and none can be started
- **THEN** the run is refused before any mapping is read, carrying what `secret-tool` said, or saying no Secret Service answered within 10 seconds where it did not exit

### Requirement: The two-way memory is a companion item holding no value

A `two-way` mapping SHALL record its last agreement in a companion item whose only attribute is `safix-sync-state`, valued the mapping's address, holding the agreement record and never the value.
A declaration naming the attribute `safix-sync-state` SHALL be refused at evaluation.
No mode SHALL delete an item.

#### Scenario: The companion holds no value

- **WHEN** a two-way mapping converges
- **THEN** the keyring holds the item and one companion item carrying only `safix-sync-state`, and the companion's secret does not contain the value
