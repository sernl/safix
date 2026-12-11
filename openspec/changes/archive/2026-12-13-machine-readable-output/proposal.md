# Proposal

## Why

safix's reporting verbs print prose only.
The findings behind that prose are already typed data (`crates/safix-core/src/check.rs:53-322`, `crates/safix-core/src/audit.rs:73-475`, `crates/safix-core/src/sync.rs:76-229`, `crates/safix-core/src/rotate.rs:33-92`), and refusals already carry stable `safix::` codes (`crates/safix-core/src/error/code.rs`).
A CI job, an editor or another tool must still parse English paragraphs written to standard error (`crates/safix/src/main.rs:649,831,899`) to learn what `check` found.
That prose is explicitly not a contract (`CHANGELOG.md`, "Versioning policy").
secretspec ships a value-free `check --json`, a human `--explain` trace, and committed JSON Schemas (`schema/resolution-report.schema.json` in secretspec 0.22.0); the comparison note lists this as the second gap (`docs/notes/research/secretspec-comparison-2026-12.md`, "What safix lacks", item 2).
The other changes in this set also need a published, versioned report shape: `toml-declarations` brings profiles that non-Nix consumers select, and `reason-and-audit-log` brings a stored record with a schema.

## What Changes

- `--json` on the reporting verbs `check`, `list`, `audit`, `sync` and the new `rotate --due --dry-run`.
  Under `--json` standard output carries exactly one JSON document and nothing else, and the exit status is the one the prose mode gives for the same run.
- `check --explain`: a value-free, per-entry account of what each entry resolved to (present or valueless, generator available, definition drifted, derived value stale, rotation due), printed as prose.
  `check --json` carries the same account as its `entries` array.
- `rotate --due --dry-run` lists what `rotate --due` would mint, in the order it would mint it, and mints nothing.
  `--json` on `rotate` is accepted only together with `--dry-run`.
- Every report document carries `"schema": "<name>/<major>"`.
  Each check finding carries a stable code under `safix::check::` and an explicit `fails` boolean, so a consumer that meets a finding it does not know can still apply the exit rule.
- A refusal of an invocation that carries `--json` is also written to standard output as one `refusal/1` document holding the stable `safix::` code.
  Standard error keeps today's rendering, and exit codes are unchanged.
- No report contains a secret value, or a digest, fingerprint or encoding of one.
  This is a requirement with a canary drill across every `--json` verb.
- Hand-written JSON Schemas (draft 2020-12) are committed under `schema/`: `check`, `list`, `audit`, `sync`, `rotate-due`, `refusal`, plus `migrate-receipt` and `migration-plan` for the JSON files `migrate` already reads and writes.
  A new verb, `safix schema [<name>]`, lists the schemas or prints one verbatim.
- A flake check validates every schema against the draft 2020-12 metaschema.
  It also validates every document the test suite emits against its schema, and fails when a schema or a finding code has no emitted example.
- `safix-core` gains `check::FindingCode`, a closed table of finding codes kept beside `Finding` the way `Code` is kept beside `Error`.
  The rotation planning that `rotate --due` performs is factored into a function that the dry run shares.
- `migrate` gains no `--json` flag: its receipt is already a JSON file (`crates/safix-core/src/migrate.rs:122-145`), and this change publishes its schema instead.

No existing output changes.
Without `--json`, `--explain` or `--dry-run`, every verb prints and exits as it does today.

## Capabilities

### New Capabilities

- `machine-readable-output`: the JSON report contract, covering the document envelope and versioning, stream discipline, the refusal document, the value-free rule, the committed schemas, and the check that binds emitted output to them.

### Modified Capabilities

- `safix-cli`: `--json` on five reporting forms, `check --explain`, `rotate --due --dry-run`, and the new `schema` verb in the closed subcommand set.

## Impact

- `crates/safix-core/src/check.rs`: `FindingCode` and `Finding::code()`, with a test that every code is distinct and under `safix::check::`.
- `crates/safix-core/src/rotate.rs`: `rotate::plan` factored out of `rotate::all`.
- `crates/safix/src/`: a new `json` module with the wire types and the document writer, a `--json` scan in `main.rs`, `check --explain` rendering in `render.rs`, the `schema` verb and its embedded registry, and a progress sink that cannot reach standard output under `--json`.
- `crates/safix/Cargo.toml`: `serde` with `derive` as a direct dependency.
  It is already in the locked graph through `safix-core`, so no crate is added (design D9).
- `schema/*.schema.json`: eight new files; `modules/flake/rust.nix`: the source filter admits `schema/`, and `safix-integration` exports the emitted-document corpus.
- `modules/flake/checks/`: a new `json.nix` holding `safix-json-schemas`, plus `cli.nix` entries for the new behavioural tests.
  `check-jsonschema` from the pinned nixpkgs is a build-time tool of that check only; it is not in the command's closure or in `Cargo.lock`.
- `docs/reference/cli.md`, `docs/reference/refusals.md` (`safix::unknown_schema`) and a new `docs/reference/json-output.md`.
- Refusal codes: one new command-level code, `safix::unknown_schema`.
