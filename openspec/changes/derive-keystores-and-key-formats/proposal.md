# Proposal

## Why

Java and .NET programs take a private key and its certificate as one PKCS#12 file, and some programs take an RSA or EC key in one PEM envelope alone.
safix holds the key and the certificate, but could produce those forms only through a script generator, which a `safix.toml` cannot declare.

Reading a PKCS#12 file made elsewhere is a risk its decoders' record supports; writing one from entries safix holds, and rewriting a key's envelope, is not.

## What Changes

- A typed generator `pkcs12_keystore` writes a PKCS#12 file from the entries its options name: `key`, `certificate`, optionally `chain`, and `password`, with `friendly_name`. An empty password needs `empty_password = true`.
- A typed generator `reencoded_private_key` writes the RSA or EC key of the entry `key` names as `pkcs8`, `pkcs1` or `sec1`.
- The named entries are the generator's dependencies: they order the run, carry a regeneration, date `derived_value_stale` and are in the definition digest.
- Both are declared in nix and in `safix.toml`, and mint without nix: the pinned OpenSSL runs in the generator sandbox, started from the `bwrap` the packaged command now carries, or the one `SAFIX_BWRAP` names.
- Evaluation refuses a generator of either type whose entry is read by someone who cannot read each encrypted source.
- A source that is not what its option takes is refused with `safix::generator_source_refused`, and a PKCS#12 file as a source with `safix::pkcs12_not_imported`, which gives the OpenSSL commands that extract it.

## Impact

- `crates/safix-core/src/typed/{convert,pem,options,tools,mod}.rs`, `sandbox.rs`, `generate.rs`, `inputs.rs`, `der.rs`, `model.rs`, `error/*`, `declaration_file/{merge,expand,resolve}.rs`, `fuzzing/`.
- `modules/flake/safix/{typed,resolve,declaration-file,types}.nix`, `modules/flake/rust.nix`, `schema/declaration-file.schema.json`.
- `docs/guides/generators.md` and the declarations, refusals, environment and command references.
- A repository declaring neither type projects what it did.
