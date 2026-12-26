# Proposal

## Why

A TLS server or a VPN that uses finite-field Diffie-Hellman needs a parameters file, and agenix-rekey ships a `dhparams` generator for it.
safix had no type for it, so the file had to be minted by a script generator that the operator wrote and the sandbox ran.

## What Changes

- A typed generator `dhparams` writes a PKCS#3 `DH PARAMETERS` PEM.
- `group` chooses an RFC 7919 group (`ffdhe2048` through `ffdhe8192`, `ffdhe4096` by default), written by `openssl genpkey -genparam`, or `generated`, which asks `openssl dhparam` for a fresh safe prime of `bits` (2048 to 8192, 4096 by default).
- The parameters are parsed before anything is written: the PEM label, the prime's size against the declaration, and the generator; a named group's prime is checked against the RFC 7919 pattern.
  A disagreement is refused with `safix::typed_generator_mismatch`.
- `openssl` is the one `SAFIX_OPENSSL` names, defaulting to the name on `PATH`; the wrapper the flake builds pins it.
- The type is accepted in nix declarations and in `safix.toml`, by both resolvers, and the editor schema names it.

## Impact

- `crates/safix-core/src/der.rs`, `typed/dh.rs` (new), `typed/options.rs`, `typed/tools.rs`, `typed/mod.rs`.
- `modules/flake/safix/typed.nix`, `modules/flake/safix/declaration-file.nix`, the editor schema, `modules/flake/rust.nix`.
- `docs/reference/declarations.md`, `docs/reference/declaration-file.md`, `docs/reference/environment.md`, `docs/guides/generators.md`.
- `crates/safix/tests/typed_generators.rs`.
- The public `TypedKind` gains `Dhparams`, and `TypedKind::ALL` grows from fourteen to fifteen entries.
