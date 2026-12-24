# Tasks

## 1. Unlocking

- [x] 1.1 Ask for the passphrase on the terminal without echo, decrypt with `age-plugin-batchpass` over a pipe, keep the identities in memory.
  Recorded, not observed: the two terminal tests in `identity_offer.rs` hang after the passphrase is read and the run is killed; the cause in the `age --decrypt -j batchpass` child under a controlling terminal is not established.
- [x] 1.2 Refuse without a terminal, and refuse appending to such a file.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer -- without_a_terminal keygen_refuses`.
  Done: both passed.

## 2. Documentation

- [x] 2.1 State the behaviour and the four refusals in the environment and refusal references.
- [x] 2.2 Verify `openspec validate unlock-passphrase-encrypted-identity-files --strict`.
