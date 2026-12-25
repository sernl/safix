## MODIFIED Requirements

### Requirement: An identity that opens nothing is named in the refusal

When no identity opens a file safix reads, writes or re-wraps, the refusal SHALL name the identities offered, the order in force, where each kind was looked for and what was found, and the variables that name an identity.
Where a run was given its identities explicitly, it SHALL say so and name no place in the environment.

#### Scenario: An identity that opens nothing

- **WHEN** `safix set` encrypts to a document whose data key no identity in the given identity file opens
- **THEN** the refusal names that identity file as opening nothing, and the variable that named it

#### Scenario: No identity file given

- **WHEN** the identity variable is set but empty and there is no default identity file
- **THEN** the refusal says no identity was found, names `SOPS_AGE_KEY_FILE` and `SAFIX_AGE_KEY_FILE` as unset, and names the path of the default file that does not exist

#### Scenario: A read is refused as a write is

- **WHEN** `safix get` reads a SOPS value or a raw age value that no identity opens
- **THEN** the refusal names where each kind was looked for, and nothing is written to standard output

## ADDED Requirements

### Requirement: A refusal names what a variable kept from being offered

The refusal over a file no identity opens SHALL name each default SSH key a variable replaced, each identity file an earlier one kept from being offered, each kind `SAFIX_IDENTITY_ORDER` leaves out, and `SOPS_AGE_SSH_PRIVATE_KEY_CMD` where it is set, because safix does not run it.

#### Scenario: A named key replaces the default one

- **WHEN** `SAFIX_AGE_SSH_KEY_PATHS` is set and does not name an existing `~/.ssh/id_ed25519`, and no identity opens the file
- **THEN** the refusal says that key was not offered because the variable replaces the default keys
