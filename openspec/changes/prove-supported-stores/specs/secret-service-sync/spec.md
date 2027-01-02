## MODIFIED Requirements

### Requirement: A session without a Secret Service is refused within a bound

Every run SHALL open with one `secret-tool` question naming no item and refuse the whole run before any mapping is read when that question fails or times out.
Every call SHALL have its own deadline of five seconds without a terminal on standard error, or two minutes with one.
A timeout SHALL stop all further keyring calls in that run.

#### Scenario: No service owns the name

- **WHEN** the session bus has no Secret Service and none can be started
- **THEN** the opening question refuses before any mapping is read

#### Scenario: An unanswered write

- **WHEN** the deadline passes while waiting for the write reply
- **THEN** safix warns that the value might have been written
- **AND** no further keyring operation starts

### Requirement: Ambiguous, wider, locked and absent states are refused without writing

A run SHALL refuse a mapping whose attributes match multiple items, a write over an item carrying additional address attributes, and an item in a locked collection.
The six KeePassXC database fields `Uuid`, `Path`, `Title`, `UserName`, `URL` and `Notes` SHALL NOT count as additional address attributes when the item path confirms the UUID.
A refusal for a locked collection SHALL name `secret-tool search --unlock` with the mapping's attributes.
Safix SHALL NOT unlock a keyring or hold its password.

#### Scenario: Two items match

- **WHEN** two items carry the declared attributes
- **THEN** the mapping is refused naming how many items matched, and neither item changes

#### Scenario: The item carries more attributes

- **WHEN** a push would write over an item with an undeclared custom attribute
- **THEN** the mapping is refused naming that attribute, and the keyring still holds one item at the address

#### Scenario: The keyring is locked

- **WHEN** the collection holding the item reports that it is locked
- **THEN** the mapping is refused naming the unlock command, and nothing is written

#### Scenario: Only the default collection is locked

- **WHEN** a pull names an item in an unlocked session collection and the default collection is locked
- **THEN** the pull imports that item

## ADDED Requirements

### Requirement: A write must fit the client's input buffer

Safix SHALL refuse writes larger than 8192 bytes before calling `secret-tool store`.

#### Scenario: A larger item already exists

- **WHEN** the keyring contains an item larger than 8192 bytes
- **THEN** a pull reads the entire item without truncation
