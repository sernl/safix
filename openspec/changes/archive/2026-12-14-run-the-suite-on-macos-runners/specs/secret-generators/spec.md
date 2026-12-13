## ADDED Requirements

### Requirement: A darwin fragment may read its own descriptor directory and nothing more of /dev/fd

The darwin envelope SHALL allow a fragment to read `/dev/fd` and the entries under it, and SHALL grant no other access to them.
`/dev/fd` lists only the calling process's own descriptors, and opening `/dev/fd/N` duplicates descriptor N with no more access than it already carries, so the allowance exposes nothing the fragment does not already hold.

#### Scenario: A fragment lists its own descriptors on darwin

- **WHEN** a fragment inside the darwin envelope expands `/dev/fd/*`
- **THEN** it reads the numbers of its own open descriptors

#### Scenario: The allowance is read-only and stands alone

- **WHEN** the darwin profile is constructed
- **THEN** it holds `(allow file-read* (literal "/dev/fd") (subpath "/dev/fd"))`
- **AND** no other rule names `/dev/fd`
