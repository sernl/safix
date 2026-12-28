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

### Requirement: No verb that takes a value writes a public output

`safix set`, `safix edit`, `safix import` and a `safix migrate` into declared entries SHALL refuse a public output with `safix::public_not_editable`, before a value is asked for and before anything is changed, naming its plaintext file and the `safix generate` command that mints it.
`safix set --missing` SHALL ask for none.

#### Scenario: A value is set onto a public key

- **WHEN** `safix set` names a public output
- **THEN** the run refuses without reading a value, and no file and no commit is made

### Requirement: check reports an encrypted copy of a public output

`safix check` SHALL report a value under the document and key a public output's placement names as the failing finding `safix::check::unclaimed_value`, naming the output, the plaintext file its value is read from, and the command that removes the copy.

#### Scenario: An earlier release encrypted one

- **WHEN** a governed document holds a value under a public output's key
- **THEN** `check` exits non-zero naming it, and after the printed command is run and committed it no longer does
