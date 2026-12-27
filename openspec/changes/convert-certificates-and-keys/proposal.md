# Proposal

## Why

A program that reads certificates or keys is particular about their encoding: a Java or Windows service wants DER, a proxy wants the leaf followed by its issuers, another wants the issuers alone.
0.7.0 refuses every such type with "safix does not convert between key formats", so one certificate is stored once per consumer and the copies drift apart at renewal.
That refusal was a choice of scope.
Changing PEM to DER and splitting a PEM chain need no password, no private-key arithmetic and no parser beyond the PEM boundary and the outer DER element, so they can be done in memory at delivery without weakening anything safix promises.

## What Changes

- A declaration takes secretspec's `type = "x509_certificate" | "x509_certificate_chain" | "x509_issuer_chain" | "pkcs8_private_key"` with `from` and `format = "pem" | "der"`, in `safix.toml` and in `flake.safix.delivery.entries`.
- `safix run` and `safix env` deliver the part of the stored value the type names, converted in memory after decryption.
- `safix.convertedSecrets` installs a converted value on NixOS, nix-darwin, Finix and home-manager.
- A value that does not convert is refused with `safix::key_unconvertible`, naming what was found.
- Masking covers a converted value in both encodings.
- The blanket refusal is narrowed to what is still excluded: importing a PKCS#12 archive, binding a password with `credentials`, and changing a key's structure at delivery.

No declaration 0.7.0 accepts changes meaning, and a repository declaring none of this projects what it did.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `toml-declarations`: the conversion types, `from` and `format` beside them, in both forms, and the narrowed refusals.
- `process-delivery`: the conversion step, its refusal, and masking of both encodings.
- `secret-installation`: `safix.convertedSecrets` and the manifest's `conversion`.
- `parser-assurance`: the oracle of the new PEM reader.

## Impact

- Code: a new module `crates/safix-core/src/key_format.rs`; the declaration reader, merge and contract in both resolvers; `deliver/mod.rs`; `install.rs`; `modules/consume/common.nix`.
- Tests: `crates/safix/tests/key_formats.rs` and two tests in `install.rs`, comparing with `openssl`; fixtures both resolvers read; a fuzz target; the checks `safix-key-formats`, `safix-installer-key-formats` and `safix-converted-secrets`.
- Docs: a guide, the declaration, option and refusal references, and the editor schema.
- Dependencies: none added.
