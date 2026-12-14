# Tasks

## 1. Bounded writes

- [x] 1.1 Write the endpoint's output with the descriptor in non-blocking mode, waiting in `poll` for room until the frame's bound and starting no write at or after it; report a frame as whole, unsent or cut.
  Verify `cargo test -j 2 -p safix-core --lib -- provider::`.
  Done: passed, including `a_reader_that_stops_reading_stops_the_write_at_the_bound`, `a_full_pipe_takes_no_byte_of_a_frame_past_its_bound` and `a_slow_reader_within_the_bound_gets_the_whole_frame`, which stall on the pipe's capacity rather than on timing.
- [x] 1.2 Bound a result holding a value by its request's deadline, answer `deadline_exceeded` when none of it was taken, and end the session when part of it was; bound every other frame by five seconds and end the session when one is not taken whole.
  Verify `cargo test -j 2 -p safix --test secretspec_provider`.
  Done: 20 passed, among them `a_reader_that_stops_reading_ends_the_session_at_the_deadline` and `a_slow_reader_within_the_deadline_gets_the_whole_value`, each over a 256 KiB value.
  Drill: waiting in `poll` with no timeout hung the unit test and turned the stalled-reader test red with "the endpoint was still writing three seconds past the deadline"; giving up on the first full pipe turned all three unit tests and the slow-reader test red with "the endpoint closed mid-frame"; each restored by undoing that one edit.

## 2. Flushes across a rotation

- [x] 2.1 Pass the access log's flush into its append internally and test that a batch flushes once per generation it writes, the rotated one before its rename, with every record present once.
  Verify `cargo test -j 2 -p safix-core --lib -- access::`.
  Done: passed, `a_batch_flushes_once_per_generation_it_touches` among them.
  Drill: dropping the rotated generation without flushing it turned that test red; restored by undoing that one edit.

## 3. Documentation and checks

- [x] 3.1 State in `docs/guides/secretspec.md` what a requester that stops reading receives, and the bytes of a stopped frame that remain.
- [x] 3.2 Verify `cargo clippy -j 2 -p safix-core -p safix --all-targets -- --deny warnings`, `cargo fmt --check` and `openspec validate bound-provider-writes-by-the-deadline --strict`.
