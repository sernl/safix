## ADDED Requirements

### Requirement: A machine may be declared pending

A machine SHALL be declarable with `pending = true` while its recipient is null, and evaluation SHALL refuse a machine declaring both, naming the remedy.
A grant reaching a pending machine, directly or through a service or group, SHALL be accepted, and each file it names SHALL be encrypted to the recipients of the rest of its audience, at the path it keeps once the machine is enrolled.

#### Scenario: A file waits for its machine

- **WHEN** alice grants an entry to the pending machine web
- **THEN** the file is `shared/alice,web/secrets.yaml`, its recipients are alice's, and the projection names web as pending on it
- **AND** declaring web's recipient and removing `pending` leaves the file's path unchanged and adds web's recipient

#### Scenario: Both are declared

- **WHEN** a machine declares a recipient and `pending = true`
- **THEN** evaluation refuses, naming the machine and saying to remove `pending` and run `safix fix`

#### Scenario: Nobody could read the entry

- **WHEN** a person with no recipient holds an entry granted to a pending machine
- **THEN** evaluation refuses, naming the pending machine and saying to declare the person's recipient

### Requirement: Nothing stands in for a pending machine's recipient

No ciphertext, recipient or text SHALL exist for a pending machine in place of the ones it lacks.
A repository declaring no pending machine SHALL project exactly what it did without the field.

#### Scenario: The recipient policy of a pending machine

- **WHEN** a file's audience names a pending machine
- **THEN** the generated policy defines no anchor for that machine, and its row among the recipients is empty

#### Scenario: No machine is pending

- **WHEN** no machine sets `pending`
- **THEN** no audience and no machine record in the projection carries the field
