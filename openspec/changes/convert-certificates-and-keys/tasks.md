# Tasks

## 1. The conversion

- [x] 1.1 Read PEM blocks and one DER structure in `key_format.rs`, over the cursor in `der.rs`, and refuse with `safix::key_unconvertible`.
- [x] 1.2 Add its fuzz target, oracle, inventory row and seed inputs.

## 2. Declarations

- [x] 2.1 Read `type`, `from` and `format` in both resolvers, project `conversion`, and narrow the refusals.
- [x] 2.2 Accept the same in `flake.safix.delivery.entries`, and add accepted and refused fixtures and the editor schema.

## 3. Delivery and installation

- [x] 3.1 Convert at delivery and mask both encodings.
- [x] 3.2 Add `safix.convertedSecrets` and the manifest's `conversion`, and convert at installation.

## 4. Tests and checks

- [ ] 4.1 Compare delivery and installation with `openssl` in `safix-key-formats` and `safix-installer-key-formats`.
- [ ] 4.2 Hold the host option at system and home scope in `safix-converted-secrets` and on nix-darwin in `safix-darwin-module`.

## 5. Documentation

- [x] 5.1 Write `docs/guides/certificates-and-keys.md` with a snippet check, and the declaration, option and refusal references.
- [ ] 5.2 Verify `openspec validate convert-certificates-and-keys --strict`.
