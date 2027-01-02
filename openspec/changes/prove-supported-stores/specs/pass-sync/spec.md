## REMOVED Requirements

### Requirement: A value whose trailing lines are spelled like fields is documented rather than refused

**Reason**: Without a declared field there is no separator, so a value can lose its own final line on the next read.
**Migration**: Run `safix audit` and recover the complete password from a trusted copy before syncing again.

## ADDED Requirements

### Requirement: A pass record must preserve the value and fields

Safix SHALL parse the proposed record before invoking `pass insert` and refuse an empty password or any difference in the recovered value or fields.
This SHALL NOT change how existing entries are read.

#### Scenario: A password ends in a field line

- **WHEN** a push with no declared fields would write a password whose last line is `login: alice`
- **THEN** safix refuses before calling `pass insert` and leaves the previous entry in place
