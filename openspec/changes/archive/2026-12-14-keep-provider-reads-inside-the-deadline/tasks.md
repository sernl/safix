# Tasks

## 1. Whose deadline, and what fills it

- [x] 1.1 Read secretspec 0.21.1's limits for an external provider.
  `secretspec/src/provider/external.rs` sets `STARTUP_TIMEOUT` to 10 seconds for spawning and initializing the endpoint and `OPERATION_TIMEOUT` to 30 seconds for each request after it; only an interactive credential broker, which `secretspec set` and `provider login` install, widens either to 300 seconds.
  secretspec prints `deadline exceeded` from `secretspec-ipc/src/error.rs` and the fallback warning from `secretspec/src/secrets.rs`.
- [x] 1.2 Time the endpoint in the NixOS VM on the builder, idle, for the two-entry fixture and for thirty entries in three documents, beside a floor of the same `git` and `sops` work.
  Two entries in one document: `provider.get_many` 35 to 50 ms against a floor of 19 to 29 ms. Thirty entries in three documents: 310 to 517 ms against 50 to 66 ms; with the access log off, 55 to 67 ms.
- [x] 1.3 Find the per-entry cost.
  strace in the VM: thirty `fdatasync` calls per thirty-entry batch, single calls up to 175 ms; three `sops` children and two `git` children per batch, as the batch requirement says.

## 2. One flush per document

- [x] 2.1 `log::append` takes several lines, writes each with one write under one hold of the lock, flushes once, and flushes a generation before rotating it away.
  `one_append_crossing_the_cap_rotates_mid_way` covers the rotation inside one append.
- [x] 2.2 `Access::record_each` writes one record per entry through one append; the endpoint calls it once per document before decrypting that document.
  `cargo test -p safix --test secretspec_provider` passes, including `every_read_is_recorded_with_the_protocol_reason` and `a_batch_decrypts_each_document_once`.
- [x] 2.3 A batch whose records cannot be written releases no value.
  `a_batch_whose_records_cannot_be_written_sends_no_value`: with the log a symbolic link, `provider.get_many` is answered `unavailable`, no `CANARY` is on the wire, and the link's target is untouched.

## 3. No value after a deadline

- [x] 3.1 A result that reaches the writer at or after its deadline is answered `deadline_exceeded` and dropped.
  `a_result_that_arrives_after_its_deadline_is_not_sent`; drill: with the check disabled the test fails printing the late `CANARY-late` frame.

## 4. The VM check

- [x] 4.1 Add the thirty-entry, three-document fixture, read it through `secretspec check` and `secretspec get`, count the endpoint's flushes for one batch with strace, and hold the batch time within twice the floor.
- [x] 4.2 Keep the guest's root in memory, so a flush inside the guest does not wait on the builder's disk.
  Observed before: on a busy builder `safix provider allow`, one flush, took 45 seconds and 11 seconds in two runs, and `secretspec check` failed with `deadline exceeded` both times.
- [x] 4.3 Drill: with the endpoint flushing once per entry again, the check fails on the flush count.
  On a disk-backed guest: `one batch over three documents flushed 30 times`, with the batch at a median 299 ms against a floor of 86 ms, which also breaks the twice-the-floor bound; with the change, 3 flushes and 112 ms against 107 ms.

## 5. Documentation

- [x] 5.1 The secretspec guide states both deadlines, what fills them, the fallback warning, what happens to the endpoint and its values, and what to try.
