# Proposal

## Why

secretspec 0.21.1 gives an external provider 10 seconds to start and initialize and 30 seconds for each operation after that (`STARTUP_TIMEOUT` and `OPERATION_TIMEOUT` in `secretspec/src/provider/external.rs`).
`secretspec check` and `secretspec run` send one `provider.get_many` for every key of a profile, so that one batch has to finish inside the 30 seconds.

The endpoint recorded each entry of a batch with its own append and its own `fdatasync` on the access log, so the batch waited on the disk once per entry.
In a NixOS VM on the project's builder, a batch of thirty entries in three documents took a median of about 320 milliseconds with the log on and about 58 with it off; one run under strace saw single flushes of up to 175 milliseconds.
On a builder busy with other builds, one flush was seen to take 45 seconds and the check `safix-secretspec-provider-vm` failed with `deadline exceeded`.

A result that reached the endpoint's writer at or after its deadline was also still written, when the thread that writes woke late.
secretspec drops such an answer, but the endpoint should not send a value once the deadline it was given has passed.

## What Changes

- The endpoint appends the records for one document's entries under one hold of the log's lock and flushes them once per log generation they reach (once, unless the log rotates part way), before that document is decrypted; the response carrying any value is built only after every document's records are flushed.
  Every entry still has its own record, written by one write of one complete line, and every record is on disk before the decryption it precedes.
- A result that reaches the writer at or after its request's deadline is discarded, wiped as it drops, and the request is answered `deadline_exceeded`.
- `safix-secretspec-provider-vm` keeps the guest's root in memory, reads a thirty-entry, three-document project through secretspec, counts the endpoint's flushes for one batch with strace, and holds the endpoint's batch time within twice a floor measured beside it.
- The secretspec guide states the two deadlines, what the fallback warning means, and what to do about it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secretspec-provider`: a batch's records are flushed per document and before any value leaves, and no value is sent after a request's deadline.

## Impact

- `crates/safix-core/src/access/log.rs`: `append` takes several lines and flushes once.
- `crates/safix-core/src/access/mod.rs`: `Access::record_each`.
- `crates/safix-core/src/provider/session.rs`: per-document recording, and the deadline check before a result is written.
- `modules/flake/checks/secretspec-provider.nix`: the wide fixture, the timing driver, the flush count and the time bound.
- `docs/guides/secretspec.md`.
- Other verbs record as before: `safix run` already writes one record for all the entries it delivers.
