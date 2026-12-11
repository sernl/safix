## ADDED Requirements

### Requirement: A failed cryptographic subprocess is named without its output

When sops or age fails during a document operation, the refusal SHALL name the program, its first argument and how it ended: the exit status, the absence of one, or that it stopped exchanging data with `safix`.
The refusal SHALL carry no byte the subprocess wrote, and SHALL say that its standard error is not shown because it can quote a value.

#### Scenario: A subprocess that exits non-zero

- **WHEN** `safix set` encrypts with sops and sops exits with a non-zero status
- **THEN** the refusal is `safix::document_operation`
- **AND** it names `sops set` and the exit status
- **AND** it says that the subprocess's standard error is not shown because it can quote a value
- **AND** neither standard output nor standard error carries the value being set

### Requirement: An identity that opens nothing is named in the refusal

When sops exits with the status it uses for a data key no identity opens, the refusal SHALL name the identity file the child was given, or, when it was given none, the places `safix` looks for one, in order.

#### Scenario: An identity that opens nothing

- **WHEN** `safix set` encrypts to a document whose data key no identity in the given identity file opens
- **THEN** the refusal names that identity file as opening nothing

#### Scenario: No identity file given

- **WHEN** the identity variable is set but empty and sops finds no identity
- **THEN** the refusal says no identity file was found and lists `SOPS_AGE_KEY_FILE`, `$XDG_CONFIG_HOME/sops/age/keys.txt` and `$HOME/.config/sops/age/keys.txt` in that order
