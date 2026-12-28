## ADDED Requirements

### Requirement: A Secret is written only as this run read it

A patch SHALL carry the `metadata.resourceVersion` of the Secret this run read, and a Secret this run found absent SHALL be written only by a create.
Where the server refuses either because the Secret changed, appeared or went away, or where a further key of a Secret safix has already written moved in the meantime, the mapping SHALL be refused with `safix::store_moved`, whose remedy is to run sync again.
safix SHALL NOT send the write again.

#### Scenario: The Secret changed after the read

- **WHEN** another writer changes any key of the Secret between safix's read and its patch
- **THEN** the server refuses the patch, the mapping is refused with `safix::store_moved` and the other writer's change stays

#### Scenario: The Secret appeared after the read

- **WHEN** another writer creates the Secret after safix found none
- **THEN** the create is refused, the mapping is refused with `safix::store_moved` and the Secret is as they made it

#### Scenario: The Secret went away after the read

- **WHEN** the Secret is deleted between safix's read and its patch
- **THEN** the mapping is refused with `safix::store_moved` and no Secret is created
