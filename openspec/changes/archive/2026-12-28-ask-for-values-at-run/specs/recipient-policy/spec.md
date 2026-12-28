## ADDED Requirements

### Requirement: A note adds no line of policy

Every note written into the policy as a comment SHALL be refused by both resolvers where it holds a control character other than a line feed or a tab, a line separator (U+2028) or a paragraph separator (U+2029).
The nix form SHALL refuse to render a policy from such a note, a person's, a machine's, an organization's or a recovery key's.
A storage root SHALL be refused where it holds any of these, a line feed or a tab.

#### Scenario: A carriage return in a note

- **WHEN** `recipient_note` holds a carriage return followed by an anchor redefining another key
- **THEN** the file is refused, and no policy is written

#### Scenario: A note of several lines

- **WHEN** a note holds line feeds alone
- **THEN** each of its lines is written as a comment
