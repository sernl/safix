## ADDED Requirements

### Requirement: An upload for a pending machine says how to end the state

`safix upload` for a machine declared pending SHALL refuse with `safix::machine_has_no_recipient`, naming the recipient to declare and saying to remove `pending`.

#### Scenario: A key is supplied for a pending machine

- **WHEN** `safix upload web --directory <dir> --identity <key>` runs while web is pending
- **THEN** it is refused, nothing is written, and the message names both changes
