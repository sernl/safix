# ejson-sync Specification

## Purpose

How one value of an EJSON file is read into a safix entry, while the file's other values, which its own tool decrypts with it, stay in memory.

## Requirements

### Requirement: An EJSON value is read into safix and never written

safix SHALL read each mapping declared under `flake.safix.ejson.mappings` with `ejson decrypt` and converge safix onto the value in mode `ejson-to-safix`.
Every other mode SHALL be refused at evaluation, and at run time before `ejson` is started.
The file SHALL NOT be changed.

#### Scenario: A pull reads one value

- **WHEN** a mapping names `api/token`
- **THEN** safix holds that value byte for byte, and the file is unchanged

#### Scenario: A mode that writes

- **WHEN** a mapping is declared `backup`
- **THEN** evaluation refuses it saying why no private way in exists
- **AND** a run reaching it anyway refuses it without starting `ejson`

### Requirement: The other values of an EJSON file stay in memory

The decrypted document SHALL be read from standard output into memory that is wiped, and no value a mapping does not name SHALL be stored, compared or reported.

#### Scenario: Another value

- **WHEN** the file holds a value no mapping names
- **THEN** no output of `safix sync ejson` contains it
