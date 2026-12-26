## ADDED Requirements

### Requirement: run masks values in the command's output when asked

Under `--redact`, for a scope declared `redact = true`, and for an entry declared `redact = true`, `run` SHALL replace each masked value with `[REDACTED]` in what the command writes to standard output and standard error.
The masked values SHALL be the delivered values, every value one is composed or extracted from, and each file-delivered value's contents, less any entry declared `redact = false`; `--no-redact` SHALL mask nothing.

#### Scenario: A value on either stream is masked

- **WHEN** `safix run --redact --only api_token -- sh -c 'echo "$API_TOKEN"; echo "$API_TOKEN" >&2'` runs
- **THEN** both streams show `[REDACTED]` and neither holds the value

#### Scenario: An entry declared visible stays visible

- **WHEN** a scope is declared `redact = true` and one of its entries `redact = false`
- **THEN** a run of the scope without flags masks every other entry and prints that one unchanged

#### Scenario: Both flags are a usage error

- **WHEN** `--redact` and `--no-redact` are given together
- **THEN** the run is refused with `run`'s usage form before anything is decrypted

### Requirement: Masking matches a value's common spellings at any split

Each masked value SHALL be matched as its bytes, without one trailing line break, in standard and URL-safe base64 with and without padding, percent-encoded, and JSON-escaped, at any split across the command's writes.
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

### Requirement: Masking leaves the command's process behaviour unchanged

Under masking, the command SHALL keep safix's standard input, its process group and safix's signal forwarding, and `run` SHALL exit with its status.
Once the command exits, `run` SHALL copy what its pipes hold and close them, without waiting for descendants that hold them open.
Masked values whose spellings exceed 1 MiB together SHALL be refused with `safix::redaction_too_large` before the command starts.

#### Scenario: A masked child keeps its status and signals

- **WHEN** a masked child exits 3, or is sent `SIGTERM` through safix, or is interrupted at the terminal
- **THEN** `run` exits 3, the child receives `SIGTERM` once, and the interrupt reaches it once

#### Scenario: A background descendant does not hold the run

- **WHEN** a masked command starts a background process that keeps the output open and exits
- **THEN** `run` exits with the command's status without waiting for the background process

## MODIFIED Requirements

### Requirement: Values reach the child's environment and files and nowhere else

No delivered value SHALL appear in any process's argument vector, in safix's own process environment, in a refusal, on safix's standard error, or in any file outside the run's staging root.
The child's three standard descriptors SHALL be inherited from `run` explicitly, except that under masking its standard output and standard error SHALL be pipes `run` reads.

#### Scenario: A canary is absent from every argument vector

- **WHEN** a run delivers a canary value to a child that sleeps
- **THEN** the canary is absent from the command line of safix, of the child, and of every process safix started on the way

#### Scenario: A canary is absent from safix's own environment

- **WHEN** the same run is inspected while the child sleeps
- **THEN** the canary appears in the child's environment and not in safix's

#### Scenario: A refusal names entries, never values

- **WHEN** any refusal of this capability is raised after a value was decrypted
- **THEN** its text and code contain the entry's name and no byte of its value

#### Scenario: A masked child sees pipes on its output

- **WHEN** a masked run starts a command at a terminal
- **THEN** the command's standard output is a pipe and its standard input is the terminal

### Requirement: What delivery exposes is stated where it is used

The help for `run` and `env` and the command reference SHALL state, for each channel, what plaintext is exposed and to whom, and SHALL state that the child's output is not filtered for values unless masking applies, and what masking does not cover.

#### Scenario: The environment's readers are named

- **WHEN** the help for `run` is read
- **THEN** it states that a process environment is readable by processes running as the same user and by root for the child's lifetime, and is inherited by every process the child starts

#### Scenario: Output is not redacted

- **WHEN** the help for `run` is read
- **THEN** it states that masking replaces values only in the command's standard output and standard error, that a value shorter than 6 bytes is not masked, and that the command can still send a value anywhere else
