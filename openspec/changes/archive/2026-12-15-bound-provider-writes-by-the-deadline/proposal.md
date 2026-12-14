# Proposal

## Why

The endpoint checked a request's deadline when a result reached its writer, then wrote the frame with a blocking write and flush.
A write that started in time could block on a full pipe and finish after the deadline, so a requester that stopped reading could receive a whole frame holding a value after it had given up, and a reader that never read again held the endpoint indefinitely.
The guide and the specification were narrowed to "never starts sending a value at or after the deadline" to stay true of that code.

## What Changes

- The endpoint's standard output is put in non-blocking mode for as long as it serves, and each frame is written in as many writes as the pipe takes, waiting in `poll` for room but never past the frame's bound, and starting no write at or after it.
- The non-blocking flag belongs to the open file description, which every duplicate of the same end shares, such as the shell's own standard output when the endpoint is started from one. The endpoint turns the flag on only when it was off, and turns it off again when it stops serving, by return, error or unwinding panic; the command's signal handler does the same for the signals it catches.
- Bare `safix provider` refuses with `safix::provider_on_terminal` when standard output is a terminal, as it already did for standard input.
- A failure to write the endpoint's output ends the command as any other failed write to standard output does: status 141 when the reader closed the pipe, 1 otherwise.
- A frame holding a value is bounded by its request's deadline. If the pipe has taken none of it by then, the request is answered `deadline_exceeded`; if it has taken part, the write stops, the frame is wiped as it drops, and the session ends, because a partial frame cannot be followed by another on the same stream.
- A frame holding no value is bounded by five seconds from when it is written, and one not taken whole by then ends the session too.
- secretspec's decoder refuses end of input in the middle of a frame as a truncated frame, so the bytes of a stopped frame are never decoded as a response.
- The access log's append takes its flush as a parameter internally, so a test counts the flushes of a batch that crosses a rotation; `append` itself is unchanged.
- The requirement is renamed to "No value is written after a request's deadline" and states the remaining exception: bytes of a stopped frame written before the deadline stay in the pipe, unterminated.

## Impact

- `crates/safix-core/src/provider/output.rs` (new), `provider/session.rs`, `provider/mod.rs`, `access/log.rs`, `error/mod.rs`, `crates/safix-core/Cargo.toml` (rustix's `event` feature), `crates/safix/src/main.rs`, `crates/safix/src/abort.rs`.
- `docs/guides/secretspec.md`, `docs/reference/refusals.md`, `docs/reference/cli/tooling.md`.
- Tests in `crates/safix/tests/secretspec_provider.rs` and the core unit tests.
