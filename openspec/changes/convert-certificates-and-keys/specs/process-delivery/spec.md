## ADDED Requirements

### Requirement: A certificate or key is converted in memory at delivery

`run` and `env` SHALL deliver a converted declaration as the first certificate of its source, every certificate after it, all of them, or the one PKCS#8 private key, as its `type` says.
Certificates SHALL keep the order they are stored in; whether each issued the one before it SHALL NOT be claimed to be verified.
The stored value and the key's structure SHALL NOT change.

#### Scenario: What is delivered is what openssl writes

- **WHEN** a bundle of a key, a leaf and two issuers, with text between the blocks, is delivered as each type and encoding
- **THEN** each value equals what `openssl` writes from the same certificate or key

#### Scenario: A private key in a bundle stays out of a chain

- **WHEN** a bundle holding a private key is delivered as a certificate, a chain or an issuer chain
- **THEN** the value holds certificates alone

### Requirement: What does not convert is refused by what it is

The source SHALL be read as PEM blocks, with LF or CRLF line endings and any text outside them, or as one DER structure.
Each block delivered SHALL carry the label its type delivers and hold one complete DER structure shaped as that type.

#### Scenario: A value that does not convert starts nothing

- **WHEN** the source is empty or malformed, holds a block whose label disagrees with its bytes, holds no certificate or no issuer where one is asked for, or for a key holds one in another structure, an encrypted one or several
- **THEN** the run refuses with `safix::key_unconvertible` before the command starts, naming the entry, the type and what was found
- **AND** no byte of the value, its label included, appears in the refusal

## MODIFIED Requirements

### Requirement: The contract's delivery fields are applied at delivery

For each selected entry `run` and `env` SHALL apply, in order: decryption, `encoding` decoding, `extract`, a conversion, then `composed`; and then deliver the result as a variable or, where `as_path` holds, as a file.
A required entry with no stored value and no `default`, and a selection violating a presence group, SHALL be refused naming every such entry at once.

#### Scenario: A default stands in for a missing optional value

- **WHEN** a selected entry has no stored value and declares `default = "info"`
- **THEN** its variable carries `info`

#### Scenario: A missing optional value is omitted

- **WHEN** a selected entry with `required = false` and no default has no stored value
- **THEN** its variable is absent from the child's environment, including any value the operator's environment held under that name

#### Scenario: Every missing required value is named at once

- **WHEN** two selected required entries hold no value
- **THEN** the run refuses with `safix::value_missing`, naming both and the verb that supplies each, `safix set` or `safix generate`

#### Scenario: A presence group is checked over the selection

- **WHEN** a presence group requires exactly one of two entries and the selection resolves both
- **THEN** the run refuses with `safix::presence_violated`, naming the group's entries

#### Scenario: An encoded value is decoded

- **WHEN** an entry declares `encoding = "base64"` and stores `aGVsbG8=`
- **THEN** it is delivered as `hello`
- **AND** a stored value outside the encoding's alphabet is refused with `safix::encoding_invalid`, naming the entry and not the value

#### Scenario: A field is extracted from a stored document

- **WHEN** an entry declares `extract = { format = "json", pointer = "/database/password" }` with `from` naming another entry
- **THEN** it is delivered as that field of the other entry's value
- **AND** the other entry is decrypted but not itself delivered unless it is selected

#### Scenario: A composed value is rendered from other entries

- **WHEN** an entry declares `composed = "postgres://${DB_USER}:${DB_PASSWORD}@db/app"`
- **THEN** it is delivered with each reference replaced by that entry's delivered value
- **AND** referenced entries the selection excludes are decrypted as inputs and not delivered

#### Scenario: A composed reference to a file-shaped entry inserts its path

- **WHEN** a composed template references an entry with `as_path` set
- **THEN** the path of that entry's staged file is inserted, and the file is staged for the child even when that entry is not selected

### Requirement: Masking matches a value's common spellings at any split

Each masked value SHALL be matched as its bytes, without one trailing line break, in standard and URL-safe base64 with and without padding, percent-encoded, and JSON-escaped, at any split across the command's writes.
A converted value SHALL also be matched as the bytes of each block delivered, and one delivered as DER as its PEM and as the lines `base64` wraps it into.
A spelling shorter than 6 bytes SHALL NOT be matched, and output that may begin a value SHALL be held back at most 100 ms.

#### Scenario: A value stalled before its last byte is masked once

- **WHEN** the command writes all of a value but its last byte, pauses longer than the hold, and then writes the last byte or exits
- **THEN** the output shows `[REDACTED]` once and no run of four or more bytes of the value

#### Scenario: Three leading bytes are the residue

- **WHEN** the command writes the first three bytes of a value, pauses longer than the hold, and writes the rest
- **THEN** the output shows those three bytes followed by `[REDACTED]`

#### Scenario: A value split across reads is masked

- **WHEN** the command writes a value whose bytes straddle the boundary of safix's read buffer
- **THEN** the value does not appear in the output

#### Scenario: Encoded spellings are masked

- **WHEN** the command prints the value base64-encoded, percent-encoded and inside a JSON string
- **THEN** none of the three spellings appears in the output

#### Scenario: A converted key is masked in both encodings

- **WHEN** a masked run is handed a private key as a DER file and prints the file, its base64, and the PEM `openssl` reads from it
- **THEN** each is printed as `[REDACTED]`
