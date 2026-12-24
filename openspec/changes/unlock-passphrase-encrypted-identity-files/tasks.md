# Tasks

## 1. Unlocking

- [x] 1.1 Ask for the passphrase on the terminal without echo, decrypt with `age-plugin-batchpass` over a pipe, keep the identities in memory.
  Recorded, not observed: the two terminal tests were killed by the picker's 20-second deadline while age ran its scrypt on a machine at load 32; run alone, the wrong-passphrase test passed in 88 seconds. They now run under a bounded 180-second deadline, not yet run again when this change was written.
- [x] 1.2 Refuse without a terminal, and refuse appending to such a file.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer -- without_a_terminal keygen_refuses`.
  Done: both passed.

## 2. Documentation

- [x] 2.1 State the behaviour and the four refusals in the environment and refusal references.
- [x] 2.2 Verify `openspec validate unlock-passphrase-encrypted-identity-files --strict`.
