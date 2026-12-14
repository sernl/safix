## ADDED Requirements

### Requirement: A batch's records are flushed per document and before any value leaves

The records of one document's entries SHALL be appended under one hold of the access log's lock and flushed once for each log generation they reach, before that document is decrypted.
No value of a batch SHALL be sent before every record of the batch is flushed.

#### Scenario: A batch flushes once per document

- **WHEN** `provider.get_many` names thirty entries the holder holds in three documents
- **AND** the log does not rotate during the batch
- **THEN** thirty audit records are appended, one per entry
- **AND** the endpoint flushes the log three times, each before the decryption of the document whose records it holds

#### Scenario: A document's records cross a rotation

- **WHEN** the records of one document reach the log's size cap part way through
- **THEN** the generation rotated away is flushed before it is renamed and the new one is flushed after the last record
- **AND** every record is in one of the two generations, in order, none lost or repeated

#### Scenario: Records that cannot be written release no value

- **WHEN** the log cannot be appended under a refusing policy and a batch is read
- **THEN** the response is an error of kind `unavailable`
- **AND** no value appears in the endpoint's output

### Requirement: No value is sent after a request's deadline

The endpoint SHALL answer `deadline_exceeded` to a request whose deadline passes before its result is written, including a result computed in time that reaches the writer at or after the deadline.
Such a result SHALL NOT be written and SHALL be wiped as it is dropped.

#### Scenario: A result that arrives late

- **WHEN** a `provider.get` result holding a value reaches the writer after the request's deadline
- **THEN** the response for that id is an error of kind `deadline_exceeded`
- **AND** the value appears nowhere in the endpoint's output
