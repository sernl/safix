# age-dotenv-sync Specification

## Purpose

How one line of a dotenv file encrypted whole with age is kept in step with a safix entry, so a file a team already shares keeps its other lines and its declared recipients.

## Requirements

### Requirement: An age-dotenv mapping converges one line of an encrypted dotenv file

safix SHALL converge each mapping declared under `flake.safix.ageDotenv.mappings` with the value its key is assigned in its file, in the declared mode.
A write SHALL change that assignment alone and leave every other line's bytes as they were.
No mode SHALL remove a line.

#### Scenario: A push changes one line

- **WHEN** a file holds comments, other keys and the mapped key with another value
- **THEN** after `safix sync age-dotenv` the file decrypts to the same text with that one value changed

### Requirement: A write encrypts to exactly the declared recipients

A write SHALL encrypt the file to the recipients `allRecipientsAfterWrite` lists and no other.
A mode that writes SHALL be refused at evaluation and at run time where the list is empty.
The new file SHALL be decrypted with the operator's own identity and compared before it replaces the old one.

#### Scenario: The list is empty

- **WHEN** a mapping in a mode that writes names a file with no declared recipients
- **THEN** the declaration is refused saying nobody declared who the file is encrypted to

#### Scenario: The writer is not on the list

- **WHEN** the declared list names only somebody else
- **THEN** the run is refused and the file is byte for byte as it was

### Requirement: The value is never on disk in the clear

The decrypted file SHALL be held in memory only, and a value SHALL reach `age` on standard input and leave it on standard output.

#### Scenario: A write leaves no plaintext

- **WHEN** a push writes a value
- **THEN** no file under the repository or the run's temporary directory holds it
