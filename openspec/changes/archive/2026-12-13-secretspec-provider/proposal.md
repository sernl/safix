# Proposal

## Why

A project that uses secretspec cannot resolve its secrets from safix custody today, so it either keeps a second store or reaches around safix with secretspec's own `sops://` provider.
A read-only probe (below) shows the second route works for reads and silently breaks safix's model on writes, which is the reason to build a provider endpoint rather than only document the route.

## What the probe found

The probe ran secretspec 0.21.1 from this flake's pinned nixpkgs, sops 3.13.3 and age 1.3.2 against a throwaway age key and two safix-shaped sops files, `secrets/safix/users/alice/secrets.yaml` and `secrets/safix/shared/alice,bob/secrets.yaml`, with a `.sops.yaml` of start-anchored, one-level rules as `safix fix` writes them.
The transcript is in `probe.md` beside this file.

Route (1), secretspec's in-tree `sops://` provider reading safix-governed files directly, works for reads of keyed YAML and JSON entries.
A single-file URI per audience file is needed (`sops://secrets/safix/users/alice/secrets.yaml`), because secretspec's templated form must contain both `{project}` and `{profile}` and safix's directories are audiences.
Inside a single file secretspec looks up `[project][profile][key]`, then `[profile][key]`, then the root `[key]` (`secretspec/src/provider/sops/mod.rs:249-290`), so a secretspec key equal to a safix `sopsKey` reads through the root fallback, and `ref = { item = "db-password" }` reads a safix entry whose name is not env-shaped.
A comma in an audience directory name is accepted in the URI.
`secretspec check`, `get` and `run` delivered all three values, and an undeclared key reported not found.

Route (1) fails safix in four ways the probe observed or the source shows:

- A write corrupts custody silently.
  `secretspec set API_TOKEN` against the alice file wrote a new nested mapping `probe: default: API_TOKEN:` beside safix's root key, re-encrypted under the existing creation rule, and every later read returned the new nested value instead of safix's.
  safix's own `set`, stamps, generator records and `check` were bypassed, and the file still looked governed.
- Whole-document formats do not read: a `.binary` file is refused by format detection ("Unsupported SOPS format: binary"), raw age is not sops at all, and a whole-document dotenv entry is read as individual keys.
- A vault puts every document under an opaque keyed-hash name, which a committed `sops://` path cannot name without disclosing the mapping.
- secretspec runs `sops` from `PATH` with its own environment, not the pinned tools, the key-service denial and the identity discovery safix applies to every child.

Route (1) is therefore documented as a read-only recipe with these limits, and route (2) is built: safix as a secretspec external provider, read-only.

## What Changes

- A new verb `safix provider`, run by secretspec rather than by a person, speaking `secretspec.provider` version 1 over its standard input and output, serving reads (`get`, `get_many`, `exists`) and value-free declaration discovery (`reflect`) of one holder's entries in one repository.
- Writes through the protocol are refused by not advertising them; a secretspec `set`, prompt or generated value can never reach safix's store this way.
- `safix provider register` writes the user claim file `safix.secretspec.json`; the NixOS consumption module can install the system claim; home-manager installs the user claim as a regular file.
- `safix provider allow <directory>` and `safix provider revoke <directory>` maintain a user-owned list of repositories the endpoint serves, so a cloned repository's `secretspec.toml` cannot direct the endpoint at it without the user's consent.
- Every read the endpoint serves is recorded in the user's audit log with the reason secretspec supplied, under the `reason-and-audit-log` policy.
- Four refusal codes: `safix::provider_on_terminal`, `safix::provider_root_not_allowed`, `safix::provider_roots_unsafe`, `safix::provider_claim_conflict`.
- A guide page states route (1)'s recipe and its limits beside the provider.

## Capabilities

### New Capabilities

- `secretspec-provider`: how safix answers secretspec's provider protocol: the URI, the mapping from secretspec addresses to safix entries, which methods exist and which are refused, the values and errors on the wire, the protocol version, the claim file and the repository allow list.

### Modified Capabilities

- `safix-cli`: `provider` joins the closed subcommand set as a machine-facing verb with operator subcommands, and the help's statement that `install` is the only machine-facing verb is revised.

## Impact

- Code: a new `crates/safix-core/src/provider/` module (framing, request decoding, address mapping, the session loop), the `provider` verb in `crates/safix/src/main.rs` and `usage.rs`, four `Error` variants and codes, a claim option in `modules/consume/nixos.nix` and `modules/consume/home.nix`.
- Dependencies: none new in the Rust graph; the framing and JSON-RPC layer is written against `serde_json`, which `safix-core` already uses.
  One new flake input, secretspec's source at the release nixpkgs packages, used only to build the conformance runner a check runs; it is a recorded decision in design.md.
- Checks: endpoint integration tests over literal frames, the conformance runner's transport-only cases, and a NixOS VM test driving the real pinned secretspec.
- Docs: `docs/reference/cli.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`, a new guide `docs/guides/secretspec.md`.
- Depends on `toml-declarations` (profiles, the contract projection, entry naming) and `reason-and-audit-log` (reason policy and audit records).
