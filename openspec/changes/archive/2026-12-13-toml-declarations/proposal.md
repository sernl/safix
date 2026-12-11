# Proposal

## Why

safix serves only projects that evaluate Nix: every declaration lives under `flake.safix.*`, and the runtime learns it by running `nix eval` on one of nineteen `safix.lib` attributes (`crates/safix-core/src/nix.rs:32-79`).
A project with no Nix cannot declare a secret, and a project that already writes `secretspec.toml` has no way to bring that contract to safix custody (`docs/notes/research/secretspec-comparison-2026-12.md`, "What safix lacks", item 5).
Eight further changes in this set (process delivery, machine-readable output, built-in generators, the secretspec provider, import and init, fuzzing, the audit log, completions) build on one declaration file and one parsed model of it; this change provides both.

## What Changes

- A declaration file, `safix.toml`, declares people and their recipients, entries with their custody (who holds each one, with whom it is shared), storage roots, rotation policies, profiles and scopes.
  Its secret vocabulary is secretspec's revision `1.0` vocabulary with secretspec's semantics wherever safix can honour them; provider vocabulary (`providers`, `ref`, `refs`, `[providers]`, `[defaults]`, caches) is refused by name, because safix is the store.
- A resolver written in Rust turns `safix.toml` into the same projection the Nix resolver emits, attribute by attribute, including the generated `.sops.yaml` text, so a machine with no Nix runs `set`, `get`, `edit`, `view`, `list`, `check`, `fix`, `keygen`, `identity` and `rotate` unchanged.
- The runtime chooses its declaration source: `--entry`/`SAFIX_ENTRY` naming a `.toml` file, else `safix.toml` at the repository root (found from the working directory upward), else the flake as today.
  A `safix.toml` may hand resolution back to the flake with `[project] resolver = "nix"`.
- The Nix surface gains `flake.safix.declarationFile`, which reads the same file with `builtins.fromTOML` and translates it into ordinary `flake.safix.*` definitions, so one file serves both worlds and the Nix resolver stays the reference.
- A flake check holds the two resolvers to identical JSON for every shared attribute, and to byte-identical policy text, over a fixture corpus, and holds them to refuse the same invalid files.
- A profile is a set of placements: the value an entry has in profile `p` lives under the placement name `<entry>--<p>`, beside the entry's own value, in the file its audience picks.
  `--profile`/`SAFIX_PROFILE` selects one; a Nix consumer who declares no profile has only `default`, and its layout does not move.
- A new projection attribute, `safix.lib.contract`, carries the application-facing fields (`description`, `required`, presence groups, `default`, `type`, `generate`, `as_path`, `composed`, `encoding`, `extract`, `variable`) per profile, and the named scopes, once, for every later change to cite.
- `safix check` reads the contract: a missing required value is a failing finding, a missing optional or defaulted value is a non-failing one, and an unsatisfied presence group is a failing finding, each per profile.
- The verbs that edit Nix declarations (`adduser`, `enroll`, `group`, `rotation set`/`unset`) and `upload` refuse under the Rust resolver with a named refusal that prints the `safix.toml` lines to write instead.
- Eight refusal codes: `safix::declaration_file_unparsable`, `safix::declaration_field_refused`, `safix::declaration_invalid`, `safix::declaration_name_collision`, `safix::declaration_not_at_root`, `safix::declaration_extends_unresolvable`, `safix::unknown_profile`, `safix::needs_nix`.
- One new crate, `toml_edit`, for TOML syntax alone, justified in design.md D11.
- The seam's names and shapes are published in `seam.md` for the changes that depend on them.

## Capabilities

### New Capabilities

- `toml-declarations`: the `safix.toml` declaration file, its vocabulary and refusals, its name normalization, profiles and scopes, the declaration-source choice, the Rust resolver and its agreement with the reference resolver, and the `safix.lib.contract` projection.

### Modified Capabilities

- `rust-runtime`: the evaluation seam requirement now admits a second resolver for the declaration-file subset, held to the reference by a check rather than by its absence.
- `safix-cli`: the global `--profile` option, `.toml` entry files, the declaration-file search, the verbs that refuse under the Rust resolver, and requiredness findings in `check`.
- `flakeless-projection`: `mkVault` and the flake-parts module accept `flake.safix.declarationFile`.
- `secret-catalogue`: a declaration file is a source of declarations that merges with Nix declarations of the same namespace.
- `recipient-policy`: the generated header names the declaration file when one is in play.

## Impact

- Code: a new module `crates/safix-core/src/declaration_file/`; `crates/safix-core/src/{nix,workspace,model,check}.rs`; `crates/safix-core/src/error/{mod,code,prose}.rs`; `crates/safix/src/{main,usage}.rs`; `modules/flake/safix/{options,default,policy}.nix` and a new `modules/flake/safix/declaration-file.nix`; `lib/default.nix` is unchanged because `mkVault` takes the option like any other.
- Checks: a new `modules/flake/checks/declaration-file.nix` with the agreement check, the refusal-agreement check and their fixture corpus; a test binary `crates/safix/tests/support/projection-dump.rs` that prints the Rust projection.
- Docs: a new `docs/reference/declaration-file.md`; `docs/reference/cli.md` (global options, the verbs that refuse), `docs/reference/refusals.md`, `docs/reference/environment.md` (`SAFIX_PROFILE`), `docs/concepts/model.md` ("From declaration to installed file"), `docs/reference/declarations.md` (`declarationFile`).
- Dependencies: `toml_edit` with default features off and `parse` and `serde` on.
- Nothing moves for a consumer who neither writes `safix.toml` nor sets `declarationFile`: the same attributes, the same shapes, the same policy text, and one new attribute, `safix.lib.contract`, whose value for them is empty.
- Plaintext exposed by design: a `default` value is plaintext committed in `safix.toml` and is readable by anyone who can read the repository, as it is in secretspec; nothing else in the file is a value.
