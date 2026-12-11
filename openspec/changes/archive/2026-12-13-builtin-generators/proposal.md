# Proposal

## Why

A safix generator is a shell script, so the common cases are written by hand every time: a random token, a WireGuard keypair, an SSH deploy key.
secretspec 0.22 covers the same cases with a type name and a few options (`secretspec/src/generator.rs:39-58`, `docs/src/content/docs/concepts/generation.mdx:24-39`), and the secretspec comparison lists this as candidate 4 (`docs/notes/research/secretspec-comparison-2026-12.md:54-56,80`).
The `toml-declarations` change makes a `safix.toml` with secretspec's `type` and `generate` vocabulary a declaration source, and refuses an enabled `generate` until this change lands, so a project without Nix has no way to mint anything.

## What Changes

- A generator may name a `type` and `options` instead of a `script`.
  All fourteen secretspec 0.22 type names are accepted, with secretspec's option names and defaults wherever safix honours the type.
- Each type mints its value by one of four routes, chosen per type and stated in design.md:
  - in process, from the operating system's random source alone: `password`, `passphrase`, `mnemonic`, `hex`, `base64`, `uuid`;
  - in process for the random bytes, with the one cryptographic step delegated to a pinned tool already on the wrapper `PATH`: `wireguard_private_key` and `age_identity` (`age-keygen -y`);
  - by driving a pinned tool already on the wrapper `PATH` with arguments safix owns, outside the envelope, as `keygen` drives `age-keygen` today: `ssh_private_key`, `rsa_private_key` and `jwk_private_key` (`ssh-keygen`), `openpgp_private_key` (`gpg`), and `age_identity` with `hybrid = true` (`age-keygen -pq`);
  - inside the existing envelope, through nixpkgs: `command`, and `x509_identity` (a reviewed `openssl` script safix ships).
  The last route needs Nix, so under the Rust resolver those two types refuse with `safix::needs_nix` at `generate` time.
- A key type's public half is written through the existing `files.<name>.secret = false` mechanism: `files.<name>` gains `output`, naming which of the type's roles (`public`, `recipient`, `certificate`, `fingerprint`, `private_key`) that entry receives.
  `check`'s public-output findings, `publicValue` and the public-store checks apply unchanged.
- A typed mint checks that its halves belong together before anything is written, and refuses otherwise.
- The definition digest covers `type` and the effective options, so changing an option reports drift; a typed generator rotates, cascades and appears in `rotate --due` exactly as a script generator does.
- The record format tag stays `safix-definition-v2`: the canonical form of every script generator is unchanged byte for byte, and the new fields are written only when `type` is set.
- `generate` no longer probes the envelope or needs nixpkgs for a run that contains no fragment.
- One runtime dependency is promoted: `getrandom` 0.4, already in the locked graph as a development dependency, becomes the runtime's only source of randomness.
  The BIP-39 English word list (MIT) is vendored as data, pinned by its SHA-256.
- New refusals: `safix::randomness_unavailable`, `safix::generator_tool_failed`, `safix::typed_generator_mismatch`.
- `safix.toml`: an entry's `type` plus `generate` translates into a typed generator; the `generate` table also accepts the safix-only keys `files` (all types), `hybrid` (`age_identity`), and `runtime_inputs` and `network` (`command`).

No existing declaration changes meaning.
A tree with only script generators sees no new finding and no digest moves.

## Capabilities

### New Capabilities

None.
Typed generation is a way of declaring a generator, so it belongs to `secret-generators`.

### Modified Capabilities

- `secret-generators`: a generator may be typed; the per-type contract, outputs and roles, the self-check of a keypair, the randomness and encoding rules, the confinement of `command`, the digest over type and options, and the envelope probe only for runs that contain a fragment.
- `rust-supply-chain`: the runtime's randomness comes from one named dependency, and vendored data carries its provenance, licence and digest.

## Impact

- `modules/flake/safix/types.nix`: `generator.type`, `generator.options`, `generatorFile.output`, and their evaluation refusals; `modules/flake/safix/resolve.nix`: the effective options, role checks and the projection of the three fields.
- `crates/safix-core/src/model.rs`: `Generator::kind` and `options`, `GeneratorFile::output`.
- New `crates/safix-core/src/typed/` (options, the four routes, one file per type family), `crates/safix-core/src/random.rs`, `crates/safix-core/src/bech32.rs`, and the key-format readers `openssh_key.rs` and `der.rs`.
- `crates/safix-core/src/generate.rs`: `mint` forks on the generator's kind; `walk` probes the envelope only when the order holds a fragment.
- `crates/safix-core/src/definition.rs`: the canonical form appends type and options when present.
- `crates/safix-core/src/declaration_file/` (owned by `toml-declarations`): the translator from `type` + `generate` to a typed generator, and the Rust port of the generator plan.
- `crates/safix-core/src/error/`: three variants and codes.
- `crates/safix-core/data/bip39-english.txt` and the crane source filter in `modules/flake/rust.nix`.
- `Cargo.toml`, `crates/safix-core/Cargo.toml`: `getrandom = "0.4"`, default features off.
- Checks: `modules/flake/checks/generators.nix` rows for the new refusals, a `safix-typed-generators` integration entry in `modules/flake/checks/cli.nix` with every tool in its closure, typed fixtures in the declaration-file agreement corpus.
- Docs: `docs/guides/generators.md`, `docs/reference/declarations.md`, `docs/reference/refusals.md`.
