## ADDED Requirements

### Requirement: Every verb that stages plaintext takes the acknowledgement

Every verb that can reach a staging root SHALL accept the disk-backed acknowledgement, with the same meaning, the same refusal without it and the same help wording as the others.
A form of a verb that stages nothing SHALL refuse the acknowledgement rather than accept it silently.

#### Scenario: upload's remote write stages under the acknowledgement

- **WHEN** `safix upload <machine> --to <address> --identity <key>` would write and no memory-backed filesystem is available
- **THEN** without the acknowledgement it is refused with the disk-backed staging refusal before any session to the address is opened
- **AND** with the acknowledgement it stages the key on the disk-backed root, writes it, and leaves no staging root behind

#### Scenario: upload's directory form refuses the acknowledgement

- **WHEN** `safix upload <machine> --directory <dir>` is given the acknowledgement
- **THEN** it is refused as a usage error naming the form that takes it, and nothing is written
