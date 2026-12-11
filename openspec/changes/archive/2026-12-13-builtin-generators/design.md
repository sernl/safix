# Design

## Context

See proposal.md for why.
These facts about the current code shape the approach.

- A generator is data that crosses one `nix eval` as JSON (`crates/safix-core/src/model.rs:85-127`, `deny_unknown_fields`), and the runtime walks `safix.lib.generatorPlan` in the resolver's order (`crates/safix-core/src/generate.rs:1-25`).
- `mint` stages inputs, runs `script` through `Nix::generator_shell` inside the envelope, and collects `$out/<name>` (`crates/safix-core/src/generate.rs:589-724`); `run_one` refuses an empty value, runs `validation`, and writes every output and its definition record in one commit (`:430-550`).
- The envelope resolves `bwrap` and `bash` through nixpkgs (`crates/safix-core/src/sandbox.rs:64-80`, `crates/safix-core/src/nix.rs:398-422`), so any fragment needs Nix; under `--entry` without `--nixpkgs` the run refuses `safix::generate_needs_nixpkgs`.
- A public output is a `files.<name>.secret = false` entry, stored under the plaintext-output root and judged by `check` from its own file (`ValuelessPublic`, `crates/safix-core/src/check.rs:208-220,854-952`).
- The definition digest is a length-prefixed canonical form tagged `safix-definition-v2`; moving the tag grandfathers every existing record into "no finding" (`crates/safix-core/src/definition.rs:79-100,152-204`).
- safix already drives pinned tools outside the envelope with arguments it owns: `age-keygen` for `keygen` (`crates/safix-core/src/keygen.rs:31-51`), `age-keygen -pq` for hybrid identities (`crates/safix-core/src/identity.rs:326-338`), `gpg` (`identity.rs:365`), `ssh-keygen` for `upload` through `SAFIX_SSH_KEYGEN` (`crates/safix-core/src/upload.rs:487-502`).
  The wrapper `PATH` carries `age`, `sops`, `gnupg`, `openssh`, `ssh-to-age`, `git` and `nix` (`modules/flake/rust.nix:93-112`); `openssl` and `wireguard-tools` are not on it.
- safix-core already writes out SHA-256 (`digest.rs`) and base64 (`base64.rs`) rather than depending on crates, and states why (`digest.rs:29-39`).
  It has no source of randomness today: every value so far came from a tool or a script.
- The pinned `age` is 1.4.0, whose `age-keygen` mints a hybrid ML-KEM-768 + X25519 identity by default and needs `-pq=false` for a native X25519 one (observed with `age-keygen --help` on this workstation).
  An `age-keygen` older than 1.3 has no `-pq` flag at all.
- secretspec 0.22 mints all fourteen types in process with RustCrypto, `pgp`, `rcgen` and `aws-lc-rs` (`secretspec/Cargo.toml`), and generates on first resolution when a value is missing (`generation.mdx:183-192`).

## Goals / Non-Goals

Goals:

- Every secretspec type name accepted with its option names, defaults and bounds, and for each one an honest statement of how safix mints it and what it needs.
- No new cryptographic implementation in safix and no new crate that implements cryptography.
- The types that a project without Nix needs most (tokens, passwords, SSH, WireGuard, age keys) work under the Rust resolver.
- A typed generator is indistinguishable from a script generator to the plan, the cascade, `rotate --due`, `check` and the bridge.

Non-Goals:

- Generating on resolution.
  A mint is a git commit, so only `generate` and `rotate` mint; `run` and `env` refuse a missing value (`process-delivery` agrees, see Depends on).
- secretspec's derived typed secrets (`from` with `pkcs12`, `pkcs8_private_key`, `x509_certificate`, `x509_certificate_chain`, `x509_issuer_chain`) and `credentials`.
  Roles (D4) cover the same need at mint time.
- Ephemeral generation through the `null` provider; provider vocabulary is refused by `toml-declarations`.
- An X.509 issuer other than `self_signed`, and certificate renewal.
- Typed generators in the clan bridge: clan has no typed generators, and a bridged entry produced by a generator is already refused as two producers.

## Decisions

### D1. Four routes, chosen per type

The routes, in the order of preference this design applies:

- R1, in process from the OS random source alone: no tool, no new cryptography, works everywhere the binary runs.
- R2, in process for the random bytes, with the one cryptographic step (a scalar multiplication) delegated to `age-keygen -y`, the pinned tool safix already resolves as `SAFIX_AGE_KEYGEN`.
- R3, a pinned tool on the wrapper `PATH` driven directly with an argument vector safix owns, outside the envelope, values over a pipe or inside the staging root.
  This is how `keygen`, `enroll` and sops are already driven; the envelope exists to confine code a declaration author wrote, and an R3 mint runs none.
- R4, inside the existing envelope through nixpkgs: the only route for code safix does not own, and for the one type that needs a tool absent from the wrapper `PATH`.

The rejected alternatives:

- secretspec's route, every type in process with RustCrypto, `pgp`, `rcgen` and `aws-lc-rs`.
  It would bring safix's first in-process key generation and signing, against the posture `modules/flake/rust.nix:59-61` states ("keeps the cryptographic surface an upstream one"); `aws-lc-rs` and `ring` vendor C and assembly; `x25519-dalek` and `curve25519-dalek` are BSD-3-Clause, outside `deny.toml`'s allow list.
  Each would be a recorded decision for a capability the pinned tools already provide.
- Every type as an R4 preset script (the comparison note's candidate 4).
  A project without Nix has no envelope and no nixpkgs, so this serves none of the consumers `toml-declarations` adds, and every token would pay a `nix shell` to read sixteen random bytes.

### D2. The per-type result

| Type | Route | What mints it | Roles (D4) | Without Nix |
| --- | --- | --- | --- | --- |
| `password` | R1 | OS random, rejection-sampled over the charset | none | yes |
| `passphrase` | R1 | OS random, 11 bits per word over the vendored BIP-39 English list | none | yes |
| `mnemonic` | R1 | OS random entropy, BIP-39 checksum through `digest.rs` SHA-256, vendored list | none | yes |
| `hex` | R1 | OS random, lower-case hex | none | yes |
| `base64` | R1 | OS random, padded standard base64 through `base64.rs` | none | yes |
| `uuid` | R1 | 16 OS random bytes, version 4 and RFC 9562 variant bits set | none | yes |
| `wireguard_private_key` | R2 | 32 OS random bytes clamped as `wg genkey` clamps; public by `age-keygen -y` over the same scalar | `public` | yes, needs `age-keygen` |
| `age_identity` | R2, or R3 with `hybrid = true` | 32 OS random bytes as a native `AGE-SECRET-KEY-1` identity, recipient by `age-keygen -y`; hybrid by `age-keygen -pq` | `recipient` | yes, needs `age-keygen`, 1.3 or later for `hybrid` |
| `ssh_private_key` | R3 | `ssh-keygen -t ed25519` or `-t rsa -b <bits>`, `-N ''`, written into the staging root | `public` | yes, needs `ssh-keygen` |
| `rsa_private_key` | R3 | `ssh-keygen -t rsa -b <bits> -m PEM`, which writes PKCS#1 (`BEGIN RSA PRIVATE KEY`); public by `ssh-keygen -e -m PKCS8` | `public` | yes, needs `ssh-keygen` |
| `jwk_private_key` | R3 | `ssh-keygen` (`ed25519`, `ecdsa -b 256`, or `rsa -m PEM`), re-encoded in process as a JWK | `public` | yes, needs `ssh-keygen` |
| `openpgp_private_key` | R3 | `gpg --batch --no-options --homedir <staging>/gnupg`, `--quick-gen-key` then `--quick-add-key`, exported armored | `public`, `fingerprint` | yes, needs `gpg` 2.2 or later |
| `command` | R4 | the declared command inside the envelope, its standard output captured | none | no: `safix::needs_nix` at `generate` |
| `x509_identity` | R4 | a reviewed `openssl` script safix ships, inside the envelope with `openssl` from nixpkgs | `certificate`, `private_key` | no: `safix::needs_nix` at `generate` |

All fourteen are delivered.
Two are delivered for Nix consumers only, and the reason differs.

- `command` runs code nobody reviewed for safix; the envelope is the only confinement safix has for that (D7), and it needs nixpkgs.
  This holds by design and no tool would change it.
- `x509_identity` needs ECDSA signing of a certificate and a PKCS#12 container, which no tool on the wrapper `PATH` performs: `ssh-keygen -Y sign` signs SSHSIG envelopes, not a TBSCertificate.
  What would change the answer: adding the `openssl` binary to the wrapper `PATH` and moving the script to R3, which makes macOS's LibreSSL `openssl` a consumer of the same flags for a project without Nix (`-addext`, `-not_before` and `pkcs12` defaults differ between them); or accepting RustCrypto `p256`, `ecdsa`, `x509-cert` and a PKCS#12 writer as a recorded decision.
  Neither is taken here because the owner's posture prefers tools and no tool in the closure suffices.

`jwk_private_key` with `algorithm = "rsa"` takes its key from `ssh-keygen -m PEM` rather than the OpenSSH format, because PKCS#1 carries the CRT parameters `dp`, `dq` and `qi` that RFC 7518 §6.3.2 requires once `p` is present, and the OpenSSH format omits `dp` and `dq`; computing them would be big-integer arithmetic over secret values in safix.

### D3. Options keep secretspec's names, defaults and bounds

| Type | Options (default) | Bounds safix enforces |
| --- | --- | --- |
| `password` | `length` (32), `charset` (`alphanumeric`) | `length` 1–4096; `charset` `alphanumeric` or `ascii` (0x21–0x7e) |
| `passphrase` | `words` (7), `separator` (`-`) | `words` 6–32; `separator` non-empty, no control characters |
| `mnemonic` | `algorithm` (`bip39`), `words` (24), `language` (`english`) | `words` one of 12, 15, 18, 21, 24 |
| `hex`, `base64` | `bytes` (32) | 1–4096 |
| `uuid` | none | |
| `command` | `command` (required) | non-empty |
| `rsa_private_key` | `bits` (2048) | 2048–8192 |
| `openpgp_private_key` | `user_id` (required), `algorithm` (`ed25519`), `bits` (3072, RSA only), `capabilities` (both) | `bits` 2048–8192; `capabilities` non-empty subset of `sign`, `encrypt`, no duplicates |
| `ssh_private_key` | `algorithm` (`ed25519`), `bits` (3072, RSA only), `comment` (none) | `bits` 2048–8192; `comment` without control characters |
| `wireguard_private_key` | none | |
| `jwk_private_key` | `algorithm` (`ed25519`), `bits` (3072, RSA only), `kid` (none) | `algorithm` `ed25519`, `p256` or `rsa`; `bits` 2048–8192 |
| `age_identity` | none; safix-only `hybrid` (false) | |
| `x509_identity` | `san` (required), `usages` (`["server_auth"]`), `valid_for` (`30d`), `issuer` (`self_signed`), `algorithm` (`p256`) | `san` entries `dns:<name>` or `ip:<address>`; `usages` subset of `server_auth`, `client_auth`; `valid_for` 1–200 days |

Two reading rules are fixed so that the Nix and Rust resolvers cannot disagree on an accepted declaration.
An `ip:` SAN is checked to parse and then kept exactly as written, not rewritten to a canonical spelling, so both projections and the digest carry the operator's text.
"Control character" and "whitespace" mean the POSIX classes `[[:cntrl:]]` and `[[:space:]]` read over ASCII, which is what Nix's regular expressions match: a C1 control or a no-break space is an ordinary character on both sides, and a test in `typed/options.rs` pins the Rust half against the Nix half.

An option the type does not take, `bits` with a non-RSA algorithm, and a value out of bounds are refused at evaluation, naming the entry, the option and the bound.
Where secretspec leaves a bound open (`password.length`, `hex.bytes`, `rsa_private_key.bits`) safix sets one and lists it in the declarations reference; a declaration secretspec accepts and safix refuses is therefore possible only outside those bounds, and is refused rather than truncated.

Three safix-only keys exist, and are documented as such: `hybrid` on `age_identity`, matching the existing `--hybrid` on `keygen`; `runtime_inputs` and `network` on `command`, which mean what they mean on a script generator.
`files` (D4) is the fourth, and is not an option: it is the generator's existing field.

### D4. Public halves are roles written through `files`

A key type has a fixed set of roles.
The entry the generator is declared on always receives the primary role and is always secret, as today.
Every other role reaches an entry only when `files.<entry>.output = "<role>"` names it.

| Type | Primary | Other roles |
| --- | --- | --- |
| `wireguard_private_key` | base64 private key | `public`: base64 public key |
| `age_identity` | `AGE-SECRET-KEY-…` line | `recipient`: `age1…` line |
| `ssh_private_key` | OpenSSH private key | `public`: `authorized_keys` line with the comment |
| `rsa_private_key` | PKCS#1 PEM | `public`: SubjectPublicKeyInfo PEM |
| `jwk_private_key` | private JWK | `public`: the same JWK without `d`, `p`, `q`, `dp`, `dq`, `qi`, with `key_ops = ["verify"]` |
| `openpgp_private_key` | armored transferable secret key | `public`: armored certificate; `fingerprint`: upper-case hex |
| `x509_identity` | base64 of an empty-password PKCS#12 | `certificate`: PEM; `private_key`: PKCS#8 PEM, secret |

Each role's text is stored exactly as the producing step writes it: a tool's trailing newline is kept (PEM, armor, OpenSSH, the `authorized_keys` line), and the single-line values safix composes (every R1 value, the WireGuard keys, the age lines, the JWKs, the fingerprint, the base64 PKCS#12) carry none, as secretspec's do.

Evaluation refuses: an `output` on a script generator's file; a role the type does not have; one role named by two files; and `secret = false` on `private_key`.
A public role may stay `secret = true`; that is a choice that costs nothing.
`files.<name>.secret` keeps its default of true, so a public half is published only when the declaration says so in a line a reviewer sees, for the reason `modules/flake/safix/types.nix:144-148` gives.

Because the roles land in ordinary `files` entries, `ValuelessPublic`, `publicValue`, `outputPath`, `safix-public-no-rule` and the one-audience rule for a generator's outputs apply with no change.

The rejected alternative was a separate `generator.publicOutputs.<role> = "<entry>"` map.
It would be a second way to name an output, and the plan, the two-producers refusal and the share derivation all read `files`; every one of them would have to learn the second spelling.

### D5. A typed mint checks its own halves before anything is written

After a key type mints and before `run_one` validates and writes, the halves are re-derived from the primary and compared; a disagreement refuses with `safix::typed_generator_mismatch`, naming the generator and the role, and writes nothing.

- `ssh_private_key`, `rsa_private_key`: `ssh-keygen -y -f <staged private>` equals the staged `.pub` key blob.
- `jwk_private_key`: the public parameters in the emitted JWK equal those in the public key `ssh-keygen` wrote.
- `wireguard_private_key`, `age_identity`: the public half is `age-keygen -y` over the private half, so it is computed rather than compared; the check is that the private half re-encodes to the scalar that was piped.
- `openpgp_private_key`: the fingerprint in `--with-colons` output of the exported certificate equals the one `--quick-gen-key` reported.
- `x509_identity`: the script compares `openssl x509 -pubkey` with `openssl pkey -pubout` before it writes `$out`, and `openssl pkcs12 -info -noout -passin pass:` succeeds.

A tool that misbehaves therefore costs a refusal, not a committed keypair whose halves disagree, which is the state `docs/guides/generators.md:91` calls incoherent.
`validation` remains available on a typed generator for checks of the operator's own, and still runs inside the envelope.

### D6. Randomness, sampling and the word list

The runtime's one source of randomness is `getrandom::fill` (getrandom 0.4): `getrandom(2)` on Linux, which blocks until the kernel pool is initialised, and `getentropy` on macOS.
A failure is `safix::randomness_unavailable` and nothing is written; there is no fallback.

Why `getrandom`: it is already in the locked graph (0.4.3, through `tempfile` under `proptest`, `MIT OR Apache-2.0`), so promoting it adds no crate to the lock and no licence to `deny.toml`; its dependencies `libc` and `cfg-if` are in the graph too.
Rejected: `rustix`'s `rand` feature, which is Linux-only (`rustix-1.1.4/src/rand/mod.rs:3`) and would leave macOS reading `/dev/urandom` by hand, two code paths for one primitive.
Rejected: `rand` and `rand_core`, which add a generator abstraction the four sampling rules below do not need.

Sampling:

- A charset of `n` symbols draws one byte at a time and accepts it only below `256 - 256 mod n` (248 for 62 alphanumerics, 188 for 94 printable ASCII), taking `byte mod n`; a rejected byte is discarded and redrawn.
  Each symbol is therefore exactly uniform.
  Rejected: secretspec's `random_range` through `ThreadRng`, which is unbiased too but brings `rand`.
- A passphrase word takes 11 bits of a 16-bit draw; 2048 divides 65536, so there is no bias.
- A mnemonic draws 128 to 256 bits (`words × 32 / 3`), appends the first `bits / 32` bits of its SHA-256, and splits the result into 11-bit indices (BIP-39).
- `hex` and `base64` encode the drawn bytes; `uuid` sets bits 48–51 to `0100` and bits 64–65 to `10`.

The word list is `bip-0039/english.txt` from `bitcoin/bips`, under the MIT licence BIP 39 declares (`License: MIT` in `bip-0039.mediawiki`).
It is vendored at `crates/safix-core/data/bip39-english.txt` with a sibling file naming the source URL, the commit it was taken from, the licence and its SHA-256, and a unit test holds the file to that digest, 2048 lines, sorted, unique, and the four-letter-prefix uniqueness BIP 39 promises.
Both `passphrase` and `mnemonic` use it, as secretspec does; the EFF lists were rejected because their licence (CC BY 3.0 US) carries an attribution duty into every binary, and a different list would make a `passphrase` declaration mean something other than it means under secretspec.
The crane source filter in `modules/flake/rust.nix:42-49` keeps only Cargo sources today, so it gains the `data/` directory, or the build would not see the file.

Zeroization: every buffer that holds random bytes, a scalar, a decoded key or a partly built value is a `zeroize::Zeroizing` allocated at its final size before it is filled, so it never reallocates and leaves a copy behind; the value leaves as a `Secret`.
A value a tool writes into the staging root is shredded with the root (`crates/safix-core/src/staging.rs`); a value a tool writes to a pipe is read into a `Secret` as sops output is today.
What is not covered is stated: the memory of `ssh-keygen`, `gpg-agent` and `age-keygen` is theirs.

### D7. `command`: what it may do and what confines it

`type = "command"` runs the declared command as `bash -euo pipefail -c <command>` inside the envelope, with its standard output connected to a file under `$out` that the runtime opens, standard input `/dev/null`, and standard error inherited.
It is the most dangerous type, because a `safix.toml` in a freshly cloned repository is attacker-controlled text that `safix generate` would run.

It may: read the nix store; run the tools `runtime_inputs` names (default `coreutils`); write its standard output, which becomes the value; print to standard error, which reaches the terminal; use CPU and memory; reach the network only if `network = true` is declared.
It may not: read the operator's home directory, identity files, SSH agent or GnuPG home (the envelope's root is a tmpfs with the store bound read-only, `crates/safix-core/src/sandbox.rs:17-23`); write anywhere but the staging root; read another value, because a typed `command` declares no `dependencies` and no `prompts` (a declaration needing them is a script generator).
Its value is exactly the bytes it printed, and output that is empty or only whitespace is refused (`safix::generator_produced_nothing`), which is secretspec's rule (`generator.rs:757-766`) and is stricter than the script contract's empty-only rule because a command's trailing newline is the usual shape of a mistake.

Without the envelope it does not run: under the Rust resolver, or on a platform with no backend, it refuses before running anything (`safix::needs_nix`, `safix::sandbox_unavailable`), and nothing converts that refusal into an unconfined run.
secretspec runs the same field with `sh -c` and the user's full authority (`generator.rs:736-743`); safix's narrower behaviour is listed as a semantic difference in the declarations reference.

On the Nix surface `type = "command"` is accepted for parity, and the documentation points a Nix author at `script`, which can declare inputs.

### D8. The data shape on both surfaces

Nix:

```nix
{
  flake.safix.users.alice.private.wg-key.generator = {
    type = "wireguard_private_key";
    files.wg-public = { secret = false; output = "public"; };
  };
  flake.safix.users.alice.private.deploy-key.generator = {
    type = "ssh_private_key";
    options = { algorithm = "ed25519"; comment = "deploy@example.org"; };
    files.deploy-key-pub = { secret = false; output = "public"; };
  };
}
```

- `generator.type`: `nullOr (enum [ the fourteen ])`, default `null`, meaning a script generator exactly as today.
- `generator.options`: `attrsOf (oneOf [ str int bool (listOf str) ])`, default `{}`, checked per type at evaluation (D3).
- `generatorFile.output`: `nullOr str`, default `null`.
- A typed generator other than `command` refuses a non-empty `script`, `prompts`, `dependencies`, `network = true` and a `runtimeInputs` other than the default; `command` refuses `script`, `prompts` and `dependencies`.
- The resolver projects `type`, the effective options (defaults filled, D9) and `files.<n>.output` onto the placement's `generator`; `script` stays `""` for a typed generator other than `x509_identity` and `command`, whose fragment the runtime supplies (D10).

`safix.toml`, through `toml-declarations`' translator:

```toml
[profiles.default]
WG_KEY = { description = "Peer key", type = "wireguard_private_key", generate = { files = { wg_public = { output = "public", secret = false } } } }
WG_PUBLIC = { description = "Peer public key" }
DB_PASSWORD = { description = "Database password", type = "password", generate = { length = 40 } }
```

`type = T` with `generate = true | { … }` becomes `generator = { type = T; options = <the table without files, runtime_inputs, network>; files = <files>; runtimeInputs; network; }`.
Under a non-default profile every name is profile-expanded (`wg_key--production`, `wg_public--production`), and a `files` entry must be declared in the same profile, which is `toml-declarations`' rule.
`type` without `generate` stays informational there and mints nothing.

The runtime model gains `Generator::kind: Option<TypedKind>` (serde `type`), `Generator::options: BTreeMap<String, OptionValue>`, and `GeneratorFile::output: Option<String>`, all with serde defaults so that a placement map from a resolver without them still deserialises under `deny_unknown_fields`.
The options reach the runtime already checked; the runtime decodes them into a typed record per type, and a shape it cannot decode is `safix::nix_schema_mismatch`, as any malformed attribute is today.

### D9. The digest covers type and effective options; the tag does not move

`definition::canonical` appends, after `files`, two fields when `type` is set: `type` length-prefixed, then `options` as a count and each effective option in key order as name, kind (`str`, `int`, `bool`, `list`) and value, lists with their own count; and each file's `output` when set.
For a script generator nothing is appended, so its bytes, and every recorded digest, are unchanged.

Effective options, after defaults, rather than the declared ones: `generate = true` and `generate = { length = 32 }` mint the same thing and must not differ in drift; a future safix that changes a default changes what a mint produces, and reporting that as drift is right.

The tag stays `safix-definition-v2`.
The rule at `definition.rs:79-87` exists so that no record reads as universal drift and no two declarations share an encoding; appending fields only where every existing record has none moves no existing digest, and a typed generator's encoding cannot be reached by a script generator because the appended fields are length-prefixed lines no script encoding ends with.
Rejected: moving to `v3`, which would turn every existing script generator's record into an unknown version, so `check` would report no drift anywhere until each value was regenerated: a fleet-wide silent gap bought for a property this design already has.
An older safix reading a typed placement fails at deserialisation before it computes a digest, so no reader ever computes a `v2` digest of a typed generator without the appended fields.

Rotation, cascades and `rotate --due` need nothing: they walk generator names from the plan, and a typed generator is a generator in the plan.
A typed generator has no dependencies, so it is only ever the head or a member of a cascade, never waiting on one.

### D10. Where the fork is in the runtime

`generate::mint` forks on `record.kind`.
`None` is today's path.
`Some(kind)` calls `typed::mint(kind, &options, &tree, outputs)`, which returns the values in the order of `outputs`, so `run_one`'s empty-value refusal, `validation`, `write`, the commit and the definition record are the one path for both kinds.

R3 tools are resolved as safix already resolves them: `SAFIX_AGE_KEYGEN`, `SAFIX_SSH_KEYGEN` and `SAFIX_GPG`, defaulting to the name on `PATH`.
A tool that cannot be started or exits non-zero is `safix::generator_tool_failed`, naming the generator, the tool and its status, with the remedy that names the variable.

`gpg` runs with `--batch --no-options --pinentry-mode loopback --passphrase ''` and `--homedir` set to a directory inside the staging root.
`gpgconf --create-socketdir` is not used: it would place the agent's sockets under `/run/user/<uid>`, outside the staging root and outside what the root's shredding reaches.
The sockets stay in the home inside the staging root, so the socket path's length is the root's, which is short on the memory-backed roots safix selects; a path over the 108-byte limit is reported by `gpg` as a tool failure rather than relocated.
The agent `gpg` starts for that home is not stopped with `gpgconf --kill`, because nothing it holds outlives the staging root.
Its cache holds passphrases and PINs, and a key without a passphrase leaves nothing in it; the key itself is read from `private-keys-v1.d` inside the home for each operation.
GnuPG 2.4's agent shuts itself down when its home directory or its socket is removed (`agent/gpg-agent.c`: inotify watches on both on linux, and a `stat` of the home every 4-second tick elsewhere), and the staging root is removed as `typed::mint`'s staged closure returns.
On this x86_64-linux host, with gnupg 2.4.9, an agent whose home was removed exited 3 to 10 ms later in eight runs out of eight, and one sent `gpgconf --kill all` first exited 46 to 77 ms after the kill began, so the kill was the slower of the two.
A run killed outright before the root is removed leaves the key files and the agent alike, and an explicit kill would not have run there either, since it would sit on the same exit paths the root's removal does.

`command` and `x509_identity` reach `Nix::generator_shell` with the fragment the runtime supplies: for `command`, the declared command; for `x509_identity`, a script compiled into the binary from `crates/safix-core/src/typed/x509.sh`, with `runtimeInputs = ["openssl", "coreutils"]` and the options passed as environment variables, none of which is a value.
`modules/flake/checks/generators.nix` resolves those names like any other.

`walk` (`generate.rs:233-278`) probes the envelope once, before the first generator, as today, but only when the order contains a generator whose route is R4 or which declares `validation`.
The same test decides `safix::generate_needs_nixpkgs` under `--entry`.
A run of R1 to R3 generators therefore needs neither nix nor a sandbox backend, which is what lets the Rust resolver's consumers mint.
Under the Rust resolver a run whose order holds an R4 or validating generator refuses with `safix::needs_nix` before anything mints, and the refusal names those entries, so the operator can still mint each other entry alone with `safix generate <user> <name>`; a run whose named entry and cascade hold none of them proceeds.

### D11. Key-format readers

`jwk_private_key` and the D5 checks read key material `ssh-keygen` wrote.
Two readers are written out in `safix-core` in the style of `age_header.rs`, strict and total, returning `Zeroizing` buffers:

- `openssh_key.rs`: an unencrypted `openssh-key-v1` private key (cipher and KDF `none`, one key) of type `ssh-ed25519` or `ecdsa-sha2-nistp256`, returning the public blob and the private scalar or seed.
- `der.rs`: a PKCS#1 `RSAPrivateKey` (version 0, nine `INTEGER`s), DER definite lengths only.

`bech32.rs` encodes and decodes BIP-173 Bech32 for the age identity and recipient lines; it is an encoding with a BCH checksum, not cryptography.

Rejected: the `ssh-key` and `pkcs1` crates, which would add several RustCrypto crates (`ssh-encoding`, `ssh-cipher`, `pem-rfc7468`, `base64ct`, `der`, `spki`, `subtle`) to read two fixed layouts.
The readers are hand-written parsers of untrusted-looking bytes, so each gets a fuzz target beside the `fuzz-parsers` ones (Depends on).

## Risks / Trade-offs

- [A non-Nix host's `ssh-keygen`, `gpg` or `age-keygen` differs from the pinned one] → R3 uses flags stable across OpenSSH 8 to 10, GnuPG 2.2 to 2.5 and age 1.1 to 1.4, except `age-keygen -pq` (age 1.3 or later), whose absence is a tool failure naming the version; D5's self-check refuses a mismatched pair whichever version produced it.
- [GnuPG creating a v5 key on some future default] → the explicit algorithm strings select v4 today; the fingerprint role's length is checked (40 hex digits), so a change is a refusal rather than a silent new format.
- [`command` in a cloned repository] → it runs only inside the envelope, with no network unless declared and no read of the operator's files (D7); the declaration is reviewed text like a script generator's.
- [The wrapper `PATH` lacks `openssl`, so `x509_identity` is Nix-only] → stated in the table and the reference, with what would change it (D2).
- [Hand-written readers in `safix-core`] → fuzzed, held to known keys `ssh-keygen` wrote, and used only on bytes a pinned tool wrote seconds earlier inside the staging root.
- [A secretspec declaration outside safix's bounds] → refused at evaluation naming the bound, never truncated or clamped.

## Migration Plan

No declaration changes meaning and no digest moves.
A typed generator is new syntax; an older safix refuses a placement carrying it at deserialisation, so the resolver and the runtime ship together, as every placement field has.
Rolling back leaves typed values and their records in the tree, readable as ordinary entries.

## Depends on

- `toml-declarations` (agreed with its author): it projects `type` and `generate` on `safix.lib.contract` and refuses an enabled `generate` with `safix::declaration_field_refused` until this change lands; this change lifts that refusal, owns the translator of D8 and the Rust port of the generator plan (Kahn's algorithm in name order, as `topoSplit` in `resolve.nix`), and adds typed fixtures to `modules/flake/checks/declaration-file/fixtures/`.
  It refuses a script `generator` table in `safix.toml` outright, and `safix::needs_nix` is its code.
- `process-delivery` (agreed with its author): `run` and `env` never mint; a missing generated value is refused with `safix::value_missing`, naming `safix generate`.
- `fuzz-parsers`: assumed to own the fuzzing harness (`cargo fuzz` targets and their check); this change adds targets for `openssh_key`, `der` and `bech32` to it.
  If that change lands later, these targets land with it.
- `machine-readable-output`: assumed to report a typed generator's `type` and roles in `list --json` from the projection; no value or option that is a value appears, and no option is a value.

## Open Questions

- Whether `x509_identity` should later move to R3 by putting `openssl` on the wrapper `PATH`; deferrable, because the declaration and the roles are the same either way.
