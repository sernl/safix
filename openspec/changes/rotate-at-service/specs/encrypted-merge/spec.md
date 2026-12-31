## ADDED Requirements

### Requirement: An open rotation stays with its entry

A merge SHALL preserve the pending or previous credential and its phase with the matching current entry, audience, definition and stamp.
A one-sided change to the unit SHALL be taken whole, regardless of blanket choices.
Changes to the unit on both branches or an explicit choice that would drop a rotation SHALL refuse.
The optional driver SHALL leave an ordinary conflict where it cannot establish this.

#### Scenario: Two candidates for one service

- **WHEN** both sides have different pending credentials for one entry
- **THEN** resolution refuses without staging a result or contacting the service

#### Scenario: An unrelated edit

- **WHEN** one side prepares a rotation and the other edits another entry in the same document without changing the audience
- **THEN** explicit resolution preserves the pending credential and the other entry's edit together
