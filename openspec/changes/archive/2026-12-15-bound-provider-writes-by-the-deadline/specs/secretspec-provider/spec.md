## RENAMED Requirements

- FROM: `### Requirement: No value starts to be sent at or after a request's deadline`
- TO: `### Requirement: No value is written after a request's deadline`

## MODIFIED Requirements

### Requirement: No value is written after a request's deadline

The endpoint SHALL start no write of a frame holding a value at or after its request's deadline and SHALL NOT wait for the reader past it.
A result that reaches the writer too late to start SHALL be answered `deadline_exceeded`.
A frame the reader has not taken whole by the deadline SHALL be stopped there, wiped, and the session ended; bytes of it written before the deadline stay in the pipe with no terminating LF.

#### Scenario: A result that arrives late

- **WHEN** a `provider.get` result holding a value reaches the writer after the request's deadline
- **THEN** the response for that id is an error of kind `deadline_exceeded`
- **AND** the value appears nowhere in the endpoint's output

#### Scenario: A reader that stops reading

- **WHEN** a `provider.get` result holding a value larger than the output pipe is written and the requester reads none of it
- **THEN** the endpoint stops writing at the request's deadline and exits
- **AND** the bytes it wrote hold no LF, so no frame is decoded from them

#### Scenario: A slow reader within the deadline

- **WHEN** the requester reads the same result in small, slow reads that finish before the deadline
- **THEN** it receives the whole frame and the session continues

## ADDED Requirements

### Requirement: A reader that stops reading cannot hold the endpoint

The endpoint SHALL give each frame holding no value at most five seconds to be taken whole by its reader, and SHALL end the session when one is not.
No later frame SHALL be written on a stream a frame was stopped part way through.

#### Scenario: A refusal nobody reads

- **WHEN** the endpoint answers a request with an error and its reader takes none of the frame for five seconds
- **THEN** the endpoint stops writing and the session ends

### Requirement: The endpoint leaves its output in the mode it found it

The endpoint SHALL turn its output's non-blocking flag on only when it was off, and when it did, SHALL turn it off again when the session ends, whether by return, error, a frame not taken, or a signal the command catches.
A process killed by an uncaught signal MAY leave the flag on.

#### Scenario: A duplicate of the output after the session

- **WHEN** a session ends normally, by a write failure, or by a frame its reader did not take
- **THEN** every duplicate of the output descriptor sees the non-blocking flag as it was before the session
