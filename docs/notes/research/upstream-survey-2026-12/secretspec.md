---
title: "Upstream survey: secretspec, 2026-12"
---

# Upstream survey: secretspec, 2026-12

Paths without a prefix are in the secretspec repository at `830904b7` unless a commit is named.
Paths under `crates/`, `docs/`, `modules/` and `flake.*` are safix's.
Nothing here was run against secretspec; every statement rests on reading the files cited.

## Range surveyed

The previous end point is `23ace6de` (2026-12-10, release 0.22.0 tree), the commit `docs/notes/research/secretspec-comparison-2026-12.md:7` names.
The 2026-11 survey has no secretspec section (`docs/notes/research/upstream-survey-2026-11.md`, section headings).
The new end point is `830904b7` (2026-12-17), 11 commits later (`git rev-list --count 23ace6de..830904b7`).

The local copy is shallow, grafted at `23ace6de` (`.git/shallow`).
The commit safix's checks pin, `5a8927d2` (v0.21.1, 2026-09-27), is present as an object, but the commits between it and `23ace6de` are not, so the 0.21.1 to 0.22.0 delta below is a tree diff plus `CHANGELOG.md`, not a commit-by-commit reading.

How the range was covered:

- Every one of the 11 commits: message and file list (`git show --stat`).
- Read in full as diffs: `46c4f267` (`secretspec/src/spec.rs`, `secretspec/src/lib.rs`, `docs/src/content/docs/sdk/rust.mdx`), `ee26ac8b`, `5a1df7fa` (`Cargo.toml`), `545ad81e` (file list: two deletions), and from `82a78258` the files `secretspec/src/integration/credential.rs`, `secretspec/src/audit.rs`, `secretspec/src/secrets.rs`, `Cargo.toml`, `secretspec/Cargo.toml`, `docs/src/content/docs/reference/cli.mdx`, `docs/src/content/docs/integrations/cargo.mdx`.
- Sampled: from `82a78258`, `integration/aws.rs`, `integration/terraform.rs`, `integration/cargo.rs`, `cli/credentials/configure.rs`, `cli/managed_file.rs` and the `claude.rs`/`docker.rs` refactor by stat only; `docs/.../integrations/aws.mdx` and `terraform.mdx` by grep; the documentation commits `c7b4bc57`, `6a37f8c7`, `830904b7` by skimming `codex.md`, `skills/secretspec/SKILL.md` and `wrangler.md`; `9c019762` and `ed940cc4` are CI workflow bumps only.
- Protocol surface, pin to head: `git diff 5a8927d2 830904b7` of `secretspec-ipc/schema`, `secretspec-ipc/src/protocol.rs`, `secretspec-ipc/src/jsonrpc.rs`, `secretspec-ipc/src/wire_integer.rs`, `conformance/ipc/`, and lines 1-700 and the timeout constants of `secretspec/src/provider/external.rs`.

## Changes upstream since the last survey

None of the 11 commits touches `secretspec-ipc/`, `secretspec/src/provider/`, `libsecretspec-resolver/`, `schema/` or `conformance/` (`git diff --stat 23ace6de 830904b7 -- <those paths>` prints nothing).
The external provider protocol, its framing, its deadlines and provider registration are therefore unchanged across the range.
The version safix's checks pin, v0.21.1 (`flake.nix:51`, `flake.lock:146`; the packaged secretspec in safix's nixpkgs evaluates to `0.21.1`, enforced by `modules/flake/checks/secretspec-provider.nix:366-367`), is older than every commit below.

| Commit | What changed for a user | Effect on safix |
| --- | --- | --- |
| `545ad81e` | Deletes the design drafts `dynamic-secrets.md` and `nixos.md`. No code. | safix cites `nixos.md` in `docs/notes/research/secretspec-comparison-2026-12.md:19,71,86` and `openspec/changes/archive/2026-12-13-reason-and-audit-log/design.md:187`; the citations resolve only at `23ace6de` now. Not a behaviour change. |
| `5a1df7fa`, merged by `eb5abfbc` | reqwest 0.12 to 0.13 with the `rustls` feature, replacing ring with aws-lc-rs for post-quantum TLS in secretspec's HTTP providers (`Cargo.toml` diff). | None: safix's `Cargo.lock` has no `ring`, `aws-lc-rs`, `rustls` or `reqwest` package. |
| `46c4f267` | Rust SDK: `Spec::scopes`, `scope_members`, `declared_secrets`, `declared_secret` and `SecretDeclaration` list scopes and tell a profile's own declarations from inherited ones without resolving values (`secretspec/src/spec.rs:90,100,111,122,227`); documented as 0.23 (`docs/.../sdk/rust.mdx`). | None: safix does not depend on the secretspec crate (no `secretspec` dependency in `crates/*/Cargo.toml`). |
| `ee26ac8b` | Test-only `cfg` change in `spec.rs`. | None. |
| `82a78258` | New `secretspec cargo`, `aws`, `terraform` verbs and the binaries `cargo-credential-secretspec` and `terraform-credentials-secretspec` (`docs/.../reference/cli.mdx`, `secretspec/Cargo.toml`). Each stores one credential in the user's default provider under an embedded spec, ignoring the project manifest, `SECRETSPEC_PROVIDER`, `SECRETSPEC_PROFILE` and `SECRETSPEC_SCOPE` (`docs/.../integrations/cargo.mdx:13-16`, `aws.mdx:32-33`), with `require_reason` forced to never and the base directory set to secretspec's config directory (`secretspec/src/integration/credential.rs:23,27-31`). The audit log's first-run notice can be suppressed and `set` progress output is gated (`audit.rs`, `secrets.rs` diffs). | No protocol change. By reading, `safix://` cannot serve as the default provider for these helpers: login and logout write and delete, which safix's endpoint does not advertise (`crates/safix-core/src/provider/mod.rs:40-46`), and a read arrives with secretspec's config directory as `base_dir`, which the endpoint enters and requires to be inside a repository on the provider-roots list (`crates/safix-core/src/provider/session.rs:689-717`). Not run. |
| `c7b4bc57`, `6a37f8c7`, `830904b7` | Documentation: Codex and Pi API-key guides, an official agent skill at `skills/secretspec/SKILL.md`, a Cloudflare Wrangler guide. | None. |
| `9c019762`, `ed940cc4` | GitHub Actions version bumps. | None. |

`CHANGELOG.md:8-26` lists these under Unreleased; the documentation marks the new features 0.23.

### Between the pin and the previous survey point

These are in 0.22.0, before `23ace6de`, so outside the 11 commits, but they apply the moment safix's pin moves and the previous note did not record them.

- Integer bounds on the wire.
  Every JSON integer in version 1 frames is now limited to 9007199254740991 and protocol versions to 4294967295 (`secretspec-ipc/schema/ipc/v1/common.schema.json` diff; `secretspec-ipc/src/wire_integer.rs`; `secretspec-ipc/src/jsonrpc.rs:213`).
  safix already applies the same bound to request ids and deadlines and the same version range (`crates/safix-core/src/provider/mod.rs:33-36`, `request.rs:204-212,256-257,317-326`), and the integers it sends are a frame limit of at most 1 MiB and `max_in_flight` 1 (`request.rs:325`, `session.rs:514`).
  safix conforms by reading.
- Responses may carry members a client does not know.
  The 0.22 client ignores unknown response members and unknown fields in initialization metadata, while requests stay strict (`secretspec-ipc/src/jsonrpc.rs:255`, `protocol.rs` diff; new client-only case `conformance/ipc/cases/client-additive-initialize.json`).
  This only loosens what safix's responses must satisfy; the provider-endpoint cases are otherwise unchanged in `conformance/ipc/cases`.
- Read retries for external providers.
  With the default retry policy of three attempts (`secretspec/src/provider/retry.rs:20-32`; `docs/.../reference/configuration.mdx:1562-1583`), the client repeats `get`, `get_many`, `exists`, `resolve_address` and `reflect` on an error the endpoint marks retryable, except `deadline_exceeded`, `cancelled` and `interaction_required` (`secretspec/src/provider/external.rs:1252-1279,1954-1975`).
  safix marks only `unavailable` retryable (`crates/safix-core/src/provider/mod.rs:130-132`), which it sends for an unwritable access log (`crates/safix-core/src/provider/response.rs:238-246`).
  Under 0.22 such a read is therefore asked up to three times before secretspec falls back; `docs/guides/secretspec.md:148-154` describes 0.21.1, which does not retry, and says so.
- Unchanged from 0.21.1 to head: the 10-second startup and 30-second operation deadlines (`secretspec/src/provider/external.rs:32-33` at both commits, as `docs/guides/secretspec.md:140` states), the registration size limit and discovery code (lines 1-700 of `external.rs` differ only in one import), the fallback warning text (`secretspec/src/secrets.rs:1388`), the error display `Provider protocol error: {kind}` (`secretspec/src/error.rs:139`), and `require_reason` defaulting to `agents` (`secretspec/src/config.rs:1232`).
- The SOPS provider deletes (0.22).
  `secretspec delete` and `secretspec import --delete-source` remove the key a read would return from a SOPS document (`CHANGELOG.md:68-73`; `secretspec/src/provider/catalog.rs` gains `deletes: true` for sops).
  This is a new way route one in `docs/guides/secretspec.md:15-49` changes a safix file; see Corrections owed.
- Unknown secret fields warn (0.22).
  secretspec now prints a warning for each unknown field in a secret declaration and ignores it (`secretspec/src/config.rs:2522-2534`); 0.21.1 ignored them silently (`docs/.../reference/configuration.mdx:234-239`).

## Feature inventory

### Declaration file

| secretspec feature | Citation | safix |
| --- | --- | --- |
| `[project]` with name and revision | `configuration.mdx:53` | Has it: `docs/reference/declaration-file.md:23-28`. |
| `require_reason` | `configuration.mdx:76` | Has it, stricter: never lowers the user's level (`declaration-file.md:132-134`). |
| `extends` | `configuration.mdx:1551` | Has it: `declaration-file.md:103-107`. |
| `[profiles.*]` with `defaults` (`inherit`, `required`, `default`) | `configuration.mdx:164-206` | Has it: `declaration-file.md:46-49,96-101`. |
| Presence groups `at_least_one`, `exactly_one` | `configuration.mdx:207` | Has it: `declaration-file.md:60`. |
| `description` required | `configuration.mdx:274-277` | Different: optional (`declaration-file.md:130`). |
| `default` | `configuration.mdx:247` | Has it: `declaration-file.md:61`. |
| `composed` | `configuration.mdx:290` | Has it: `declaration-file.md:65`. |
| `as_path` | `configuration.mdx:812` | Has it: `declaration-file.md:64`; delivered by `run` into a memory-backed staging root removed on exit (`docs/reference/cli/reading-values.md:126`). |
| `encoding` | `configuration.mdx:855` | Has it: `declaration-file.md:66`. |
| `extract`, with `from` | `configuration.mdx:910` | Has it: `declaration-file.md:67-68`; without `from` it reads safix's own stored value (`declaration-file.md:137`). |
| `[scopes]` | `configuration.mdx:349` | Has it: `declaration-file.md:51-53`. |
| `type` with `generate`, fourteen generation types | `configuration.mdx:1417-1441` | Has it: the same fourteen types and secretspec 0.22's option names (`declaration-file.md:62-63`, `crates/safix-core/src/typed/options.rs:1-8`); script generators in nix (`declaration-file.md:122`). |
| Typed conversions (`pkcs12`, `pkcs8_private_key`, `x509_certificate`, chains), `format = pem/der`, `credentials` | `configuration.mdx:1021-1183` | Not applicable: "safix does not convert between key formats" (`declaration-file.md:124`). |
| `prompt = true` during `run` | `configuration.mdx:1335` | Not applicable: "safix asks for no value from a declaration" (`declaration-file.md:123`); `safix set --missing` asks for each required entry without a value (`docs/reference/cli/writing-values.md:63-74`). |
| `providers` per secret, fallback chains, `[providers]` aliases, `[defaults] providers`, `ref`, `refs` | `configuration.mdx:125-163,248-250,529` | Not applicable: "safix is the store, so a declaration names no provider" (`declaration-file.md:115`). A secretspec manifest keeps this role and can list `safix://` in a chain (`docs/guides/secretspec.md:91-113,151-154`). |
| Credential-aware alias values | `configuration.mdx:587-625` | Not applicable, same rule. |
| Inline provider cache, cached fallback | `configuration.mdx:647-720` | Not applicable, same rule; safix has no value cache. |
| Audit log configured in user config only | `configuration.mdx:746` | Different mechanism: safix's access log with reasons (`docs/concepts/access-log.md`, `docs/guides/secretspec.md:123-130`). |
| Output redaction in `run` (0.22) | `configuration.mdx:772-810` | Lacks it: no redaction in `crates/safix/src` (`rg -i redact` finds only unrelated comments in `crates/safix-core/src/enroll/card.rs`). |
| Provider retry policy | `configuration.mdx:1562` | Not applicable: no providers. |
| Editor schema for the manifest (`secretspec schema --config project`) | `cli.mdx:733-750` | Lacks it: `safix schema` publishes report schemas only (`docs/reference/cli/tooling.md:66`). |
| Custody, storage, rotation, host placement | none | safix's own (`declaration-file.md:69-79,83-87`); secretspec has none of these. |

### Commands

| secretspec | Citation | safix |
| --- | --- | --- |
| `init --from <provider>` | `cli.mdx:45-88` | Narrower: `safix init --from <dotenv>` only (`writing-values.md:11-25`). |
| `add` | `cli.mdx:751` | Different: `safix import --declare` adds a source's undeclared keys (`writing-values.md:113-128`); no standalone verb. |
| `check`, `--json`, `--explain`, prompting | `cli.mdx:578-660` | Has `check --json`/`--explain` (`docs/reference/cli/drift-and-convergence.md:11,54`; `docs/reference/json-output.md:14-19`); prompting is `set --missing`. |
| `get` | `cli.mdx:664` | Has it (`docs/reference/cli.md:35`). |
| `set` | `cli.mdx:798` | Has it (`docs/reference/cli.md:31`). |
| `delete` | `cli.mdx:856` | Not in the subcommand table (`docs/reference/cli.md:28-57`); not established how safix removes an entry's value. |
| `run`, `--scope`, `--config-env` | `cli.mdx:907` | Has `run --scope/--only/--all` (`reading-values.md:114-156`); `--config-env` is not applicable (no provider configuration variables). |
| `export --format` | `cli.mdx:1045` | Has it as `safix env --format shell|dotenv|json|gha` (`reading-values.md:176-203`); the verb name `export` is retired in safix (`docs/reference/cli.md:132`). |
| `import <provider> [--delete-source]` | `cli.mdx:1081` | Narrower: from a dotenv or JSON file or stdin (`writing-values.md:113-128`). |
| `schema` (typed shape for quicktype) | `cli.mdx:697-731` | Lacks it; `safix schema` is report schemas (`tooling.md:66`). |
| `audit` | `cli.mdx:1200` | Has it as `safix log [--json]` (`docs/reference/cli.md:41`, `json-output.md:19`); safix's `audit` is password-manager comparison (`cli.md:44`). |
| `cache clear` | `cli.mdx:1164` | Not applicable: no cache. |
| `config global init/show`, `provider add/list/remove/login` | `cli.mdx:91-285` | Not applicable: no providers. |
| `serve` (resolver protocol for SDKs) | `cli.mdx:1225-1240` | Lacks a resolver; safix serves the provider side only (`docs/reference/cli/tooling.md:87`). |
| `completions` | `cli.mdx:1268` | Has it (`tooling.md:8`). |
| `git`, `docker`, `claude` configure/login/logout | `cli.mdx:334-577` | Lacks them. |
| `cargo`, `aws`, `terraform` (new, `82a78258`) | `cli.mdx:286-333` | Lacks them; by reading, `safix://` cannot back them (see the table above). |

### Providers

secretspec lists 36 built-in providers (`docs/.../reference/providers.mdx:864-899`) plus external providers over IPC.
safix is a store, not a client of these; it syncs declared mappings with five stores (`docs/reference/cli/password-managers.md:5,11`) and imports from files.

| secretspec provider | safix |
| --- | --- |
| `dotenv` | `safix import`, `safix init --from`, `safix env --format dotenv` (`writing-values.md:11-25,113-128`; `reading-values.md:203`). |
| `file` | No sync; `as_path` delivers a value as a file (`reading-values.md:126`). |
| `env`, `null` | Not applicable; `safix run` sets the environment (`reading-values.md:120`). |
| `systemd-credential` (read) | Different mechanism: safix installs files at activation, which a unit can pass on with `LoadCredential` (`docs/guides/templates-and-services.md:15-24`); a systemd-credentials delivery path for host identities "does not exist yet" (`crates/safix/src/usage.rs:1491-1492`). |
| `kdbx` | Two-way sync with KeePassXC (`docs/guides/syncing-password-managers.md:140`). |
| `pass` | Sync with a `pass` store (`syncing-password-managers.md:174`). |
| `onepassword` | Sync with 1Password (`syncing-password-managers.md:244`). |
| `bw` | Sync with a Bitwarden personal vault (`syncing-password-managers.md:205`). |
| `sops` | Reads safix's own files; documented as route one with its write hazards (`docs/guides/secretspec.md:15-49`). |
| `age` | safix stores raw age entries (`declaration-file.md:74`); whether secretspec's `age://` reads them was not checked. |
| `keyring`, `gopass`, `protonpass`, `passbolt`, `lastpass`, `dashlane`, `keeper`, `bws`, `doppler`, `infisical`, `vault`, `openbao`, `setec`, `fly`, `cloudflare`, `gcsm`, `awssm`, `awsps`, `scaleway`, `akv`, `aac`, `kubernetes`, `ejson` | Lacks sync or import. What safix offers instead is composition: a secretspec manifest can list `safix://` beside any of these in a fallback chain, so values move between them only through secretspec (`secretspec import`, which safix refuses as a destination: `docs/guides/secretspec.md:121`). |

### SDKs, types and integrations

| secretspec | Citation | safix |
| --- | --- | --- |
| Rust SDK with `declare_secrets!` derive macro reading the manifest at compile time | `docs/.../sdk/rust.mdx:19`, `secretspec-derive/` | Lacks typed access generation; `safix-core` is a workspace library (`crates/safix-core`). |
| SDKs for C#, Elixir, Go, Haskell, JVM, Node.js, PHP, Python, Ruby, Rust, Swift | `docs/src/content/docs/sdk/` | Not applicable by design choice in the previous note ("one external provider reaches the same languages", `secretspec-comparison-2026-12.md:66`): every SDK resolving through secretspec reaches `safix://`. |
| Type generation via `secretspec schema` and quicktype | `cli.mdx:711-731` | Lacks it. |
| devenv: `config.secretspec.secrets.<NAME>` in `devenv.nix` | `docs/.../quick-start.mdx:67-78` | Lacks a devenv module; a devenv project using secretspec reaches safix through `safix://`. The devenv side was not read (no local copy). |
| Conformance suite, fuzz targets | `conformance/`, `fuzz/` | safix runs secretspec's provider-endpoint conformance profile against its binary (`modules/flake/checks/secretspec-provider.nix:8-13,365-375`). |

### Where they overlap and where they compose

They overlap in the declaration vocabulary and in delivery to one process: `safix.toml` accepts secretspec's per-secret fields other than provider routing, and `safix run`, `safix env`, `safix import` and `safix init --from` do for a safix repository what `secretspec run`, `export`, `import` and `init --from dotenv://` do for a provider (`declaration-file.md:6,128-139`).
They differ in who holds the value: secretspec delegates storage, encryption and access to a provider (`docs/src/content/docs/comparison.md:6-45`), while safix is the encrypted store with declared custody (`declaration-file.md:83-87`).
They compose through `safix://`: a secretspec manifest names safix as one provider in a chain, secretspec does routing, fallback, SDK delivery and redaction, and safix does custody, the provider-roots gate and the access log, read-only (`docs/guides/secretspec.md:51-121`).

## Candidates for adoption

1. Output redaction in `safix run`.
   A user gains masking of exact secret bytes in a child's stdout and stderr, reducing leaks into logs and agent transcripts, as secretspec 0.22 does (`configuration.mdx:772-810`).
   Cost: the run path in `crates/safix` would pipe and filter both streams with a streaming matcher and an ANSI-aware terminal mode; several hundred lines and tests; not breaking if opt-in, behaviour-changing if default, since piping changes a child's terminal detection and buffering (secretspec documents the same, `configuration.mdx:798-802`).
   Security: it is not isolation; encoded or partial values pass, which the help text must say.
   Recommendation: needs the owner's decision, on opt-in versus default.
2. An editor JSON Schema for `safix.toml`.
   A user gains completion and validation in editors, as `secretspec schema --config project` offers (`cli.mdx:733-750`).
   Cost: one more name under `safix schema` (`tooling.md:66`) generated from the declaration-file reader's rules; small, not breaking.
   Security: none.
   Recommendation: adopt.
3. Native credential helpers for Cargo, AWS, Terraform, Git, Docker or Claude Code.
   A user would gain registry and cloud tokens served from custody without a project manifest.
   Cost and conflict: the helpers' login and logout write and delete user-level records with no project, while a safix value lives in a repository with declared custody, and safix's endpoint refuses writes by design (`docs/guides/secretspec.md:121`).
   Recommendation: do not adopt; state in the guide that these helpers need a writable default provider and do not work with `safix://` as the default (owner's call on wording).
4. Moving the secretspec pin to 0.22 when nixpkgs packages it.
   A user gains checks against the release most secretspec users now run.
   Cost: `flake.nix:51` and the guide's version statements; review the retry behaviour above against `docs/guides/secretspec.md:148-154` and add the SOPS delete hazard to route one.
   By reading, the endpoint already meets 0.22's integer bounds and response rules.
   Recommendation: adopt when nixpkgs moves; the check at `secretspec-provider.nix:366-367` forces the two to move together.
5. A resolver (`serve`), SDKs, typed-accessor generation, a devenv module.
   Recommendation: do not adopt; each is reached through secretspec with `safix://`.

## Corrections owed in safix now

1. `docs/reference/declaration-file.md:138` says safix's custody, storage and placement fields are ones "a secretspec reader would refuse".
   By reading secretspec, unknown fields in a secret declaration are ignored, with a warning in 0.22 (`secretspec/src/config.rs:2522-2534`) and silently in 0.21.1 (`configuration.mdx:234-239`); unknown top-level tables such as `[users]` and `[storage]` are ignored because `Config` does not deny unknown fields (`secretspec/src/config.rs:675-676`).
   The one exception found is `format`, which 0.22 knows and refuses with any type other than `pkcs8_private_key` or `x509_certificate` (`secretspec/src/config.rs:2717-2719`).
   Not run.
2. `docs/guides/secretspec.md:38-45` lists what a write through route one does with `set` only.
   From 0.22, `secretspec delete` and `secretspec import --delete-source` through `sops://` remove the root key from a safix file (`CHANGELOG.md:68-73`), with the same unrecorded effect the guide describes for `set`.
3. `docs/notes/research/secretspec-comparison-2026-12.md:18-19,71,86` and `openspec/changes/archive/2026-12-13-reason-and-audit-log/design.md:187` cite `nixos.md` and `dynamic-secrets.md`, deleted in `545ad81e`; they hold at `23ace6de`, which the note's header names, and the openspec citation carries no commit.
   The same note's list of what safix lacks (`secretspec-comparison-2026-12.md:43-62`) predates safix's `run`, `env`, `check --json`, `import`, `init --from`, typed generators, completions and `provider`; that is a dated note, not a statement about upstream.

No safix statement about secretspec's protocol, deadlines, registration or error text was found to be untrue at `830904b7`.

## Not established

- The commits between v0.21.1 and `23ace6de`: the copy is shallow, so the 0.22.0 protocol changes are attributed by tree diff and `CHANGELOG.md`, not by commit.
- Which secretspec version current nixpkgs-unstable packages: not fetched; only safix's locked nixpkgs (0.21.1) was evaluated.
- Conformance of `safix provider` with secretspec 0.22 or `830904b7`: established by reading only; neither the conformance runner nor the CLI at those versions was run.
- Whether the Cargo, AWS and Terraform helpers fail with `safix://` as the default provider exactly as read: not run.
- Whether `safix://` works as a credential source in a credential-aware alias (`configuration.mdx:587-625`): not read or run.
- How each retried read under 0.22 appears in safix's access log: not run.
- Whether secretspec's `age://` provider reads a safix raw age entry: not checked.
- The devenv side of the secretspec integration: no local devenv copy.
- How safix removes a stored value, as `secretspec delete` does: not found in `docs/reference/cli.md:28-57`; not searched further.
- When 0.23, which the new documentation names, is released.
