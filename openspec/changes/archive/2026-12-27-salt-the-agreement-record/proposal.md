# Proposal

## Why

A two-way mapping records its last agreement in the store, as an unsalted SHA-256 digest of the agreed value.
Whoever can read the record and not the value, such as a member of a LastPass folder whose limit lists the companion and leaves out the account, can test guesses against it offline, billions a second, and against every record at once.

## What changes

- The record becomes `safix-sync-v2 m=<KiB>,t=<passes>,p=<lanes> <salt> <hash>`: Argon2id under a random 16-byte salt of its own, at 19 MiB and two passes, which costs tens of milliseconds a check.
- A record is checked by hashing a value under the record's own salt and parameters and comparing in constant time, rather than by comparing two records.
- A record's parameters are bounded when it is read, so an altered one cannot exhaust the machine.
- A `safix-sync-v1` record is still checked as what it is, and is replaced when its mapping next records an agreement; no run writes a record for that reason alone.
- Where the two sides differ and the record is damaged or in an unknown format, the mapping is not judged, with `safix::sync_memory_unreadable`, rather than taken for one with no record.
- The rule is one module that every store target's convergence uses; no target holds a format of its own.
- The clan target keeps its own line, `safix-bridge-sync-v1`, because it is inside a companion entry encrypted to the same audience as the entry it is about.

## Capabilities

### New capabilities

- `agreement-record`: what a two-way mapping records of its last agreement on a store target.

## Impact

- `crates/safix-core/src/agreement.rs` (new), `converge.rs`, `endpoint.rs`, `sync.rs`, `error/`.
- New dependency: `argon2` 0.6 without default features, which adds eleven crates to the lock file; nothing in the graph held a memory-hard hash.
- The LastPass, Secret Service and syncing guides, the password-managers reference, the refusal table and the threat model.
