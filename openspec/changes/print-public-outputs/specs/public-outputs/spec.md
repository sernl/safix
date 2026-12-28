# public-outputs Specification Delta

## ADDED Requirements

### Requirement: A store or clan mapping reads a public output and never writes one

`safix sync` SHALL read a mapped public output from its plaintext file in the modes that only read safix's side, `safix audit` SHALL compare that file in every mode, and clan mappings SHALL do the same.
Evaluation SHALL refuse a mapping whose mode can write safix's side, `<target>-to-safix` or `two-way`, onto a public output, from a hand-written mapping, a mirror or a `safix.toml`, naming the mapping and the entry.

#### Scenario: A public key is mirrored into a password manager

- **WHEN** a `safix-to-<target>` or `backup` mapping names a minted public output and `safix sync` runs
- **THEN** the store holds the plaintext file's bytes, and `safix audit` reports the two sides agreeing

#### Scenario: A two-way mapping names one

- **WHEN** a `two-way` mapping names a public output
- **THEN** evaluation refuses it, because only the generator writes the value and one from the store would not belong to what it minted

### Requirement: The secretspec endpoint serves a public output

The endpoint SHALL answer reads of a public output from its plaintext file, SHALL record each as it records a secret's, and SHALL answer it as missing only while that file is absent or empty.

#### Scenario: secretspec asks for the public half of a key pair

- **WHEN** a session asks for a minted public output
- **THEN** the answer is `found` with the file's contents
