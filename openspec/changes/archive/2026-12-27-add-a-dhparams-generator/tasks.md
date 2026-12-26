# Tasks

## 1. The type

- [x] 1.1 Mint a named group through `openssl genpkey -genparam -algorithm DH -pkeyopt group:<name>` and a fresh prime through `openssl dhparam -outform PEM <bits>`, with arguments safix owns and nothing secret in them.
- [x] 1.2 Parse the PEM as PKCS#3, check its size against the declaration and a named group's prime against RFC 7919, and refuse a disagreement before anything is written.
  Verify `cargo test -j 2 -p safix --locked --test typed_generators -- dh`.
  Done: a stand-in `openssl` returning 2048-bit parameters to a declaration of 3072 bits is refused with `typed_generator_mismatch` and commits nothing.
- [x] 1.3 Check the options at evaluation in both resolvers and in the editor schema.

## 2. Observation

- [x] 2.1 A named group run against the real `openssl` writes the published RFC 7919 `ffdhe2048` parameters.
  Verify `cargo test -j 2 -p safix --locked --test typed_generators -- a_named_dh_group_is_the_published_one`.
- [x] 2.2 Recorded, not observed: the `generated` path against the real `openssl`.
  `openssl dhparam 2048` did not finish in 13 minutes 34 seconds on the loaded development machine; the path is exercised through a stand-in `openssl` that records its argument vector, which is asserted to be `dhparam -outform PEM 2048`, the form `openssl-dhparam(1)` documents.

## 3. Wiring and documentation

- [x] 3.1 Put `openssl` on the wrapper's `PATH` and set `SAFIX_OPENSSL` by default to the pinned one.
- [x] 3.2 State the type in the declarations reference, the declaration-file reference, the environment reference and the generators guide.
