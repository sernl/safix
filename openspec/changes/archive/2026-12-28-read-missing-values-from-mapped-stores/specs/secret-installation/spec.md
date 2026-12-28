# secret-installation delta

## ADDED Requirements

### Requirement: No installation reads a mapped store

`safix install` and every machine and user profile SHALL install a value from the repository alone, whatever `fallback` its entry declares, because an activation has no operator's session with a store.
An entry that rests on a fallback SHALL fail an installation as any entry without a value does.

#### Scenario: A host is rebuilt

- **WHEN** a host's profile selects an entry that declares `fallback` and holds no value
- **THEN** its installation fails as it does for an entry declaring none, and no store client is started
