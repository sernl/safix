# secretspec-provider delta

## MODIFIED Requirements

### Requirement: Missing means not placed, and every failure is an error

The endpoint SHALL return `missing` only when the declarations place no value at the address or the placed value has not been stored.
A placed value that has not been stored and whose entry declares `fallback` SHALL be an error of kind `operation_failed` whose message is `safix::fallback_not_served`, from `provider.get`, `provider.get_many` and `provider.exists` alike, and no store SHALL be asked.
Every other failure SHALL be an error with a stable kind, never `missing`.

#### Scenario: An undeclared key

- **WHEN** `provider.get` names a key no entry's variable equals in the profile
- **THEN** the result is `missing`

#### Scenario: A declared entry with no ciphertext yet

- **WHEN** the holder holds the entry and its document does not exist
- **THEN** the result is `missing`

#### Scenario: An entry resting on a fallback

- **WHEN** the entry declares `fallback = ["openbao"]` and safix holds no value for it
- **THEN** the response is the error `safix::fallback_not_served`, and no store client is started

#### Scenario: An entry the holder does not hold

- **WHEN** the address resolves to an entry another holder holds and this one does not
- **THEN** the response is an error of kind `permission_denied`

#### Scenario: No identity decrypts

- **WHEN** the invoking user's identities include no recipient of the document
- **THEN** the response is an error of kind `permission_denied`
