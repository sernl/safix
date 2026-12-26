# Tasks

## 1. Unlocking

- [x] 1.1 Ask for the passphrase on the terminal without echo, decrypt with `age-plugin-batchpass` over a pipe, keep the identities in memory.
  Verify `cargo test -j 3 -p safix --locked --test identity_offer`.
  Done: both terminal tests passed with the rest of the file, 10 of 10 in 3.6 seconds at load 26. An earlier run of the file at load 40 took 379 seconds and they passed then too; at load 32 the former 20-second picker deadline had killed them while age ran its scrypt, and they now run under a bounded 180-second deadline.
- [x] 1.2 Refuse without a terminal, and refuse appending to such a file.
  Verify `cargo test -j 2 -p safix --locked --test identity_offer -- without_a_terminal keygen_refuses`.
  Done: both passed.

## 2. Documentation

- [x] 2.1 State the behaviour and the four refusals in the environment and refusal references.
- [x] 2.2 Verify `openspec validate unlock-passphrase-encrypted-identity-files --strict`.
