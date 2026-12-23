---
title: "secretspec compared with safix, 2026-12-11"
---

# secretspec compared with safix

This note compares safix v0.4.0 with [secretspec](https://github.com/cachix/secretspec) at commit `23ace6d` (2026-12-10, release 0.22.0, Apache-2.0).
Four read-only surveys produced the findings; the claims marked *checked* were re-read against source afterwards, and the rest rest on the surveys' own citations.
Paths without a prefix are in the secretspec repository.
`nixos.md` and `dynamic-secrets.md` were deleted upstream in `545ad81e` (2026-12-11); every citation of them here holds at `23ace6d`.

## What secretspec is

secretspec separates the declaration of what an application needs from where the values live (`secretspec/README.md:17-19`).
A committed `secretspec.toml` names each secret with a description, per-profile requirements and optional generation; a user-level config chooses providers; `secretspec run -- cmd` resolves the values and hands them to one process.
It describes itself as the application-facing layer and leaves encryption at rest, identity, access control and retention to the provider (`docs/.../comparison.md:6-45`).
It ships about forty providers, typed access through a Rust macro, and SDKs for eleven languages over one Rust core.

It has no rotation and no dynamic secrets ("not currently available and has no assigned target release", `comparison.md:39`); `dynamic-secrets.md` is a draft with no implementing code.
Its NixOS integration (`nixos.md`) is a design proposal; only the read-only `systemd-credential://` source exists, and the proposal says secretspec "should not reimplement age or SOPS" and that encrypted files in git remain the job of agenix or sops-nix (`nixos.md:31-43`, *checked*).

## How the two relate

The two projects overlap little.
safix owns custody: who may decrypt what, ciphertext in git, recipient policy, activation-time installation, generators, rotation, migration and bridge sync.
secretspec owns the contract between an application and whatever store holds the values, and the delivery of values to a process.
secretspec already has `sops://` and `age://` providers (`secretspec/src/provider/catalog.rs:47,218`), so the layers can stack.

| Concern | safix | secretspec |
| --- | --- | --- |
| Declaration | Nix options under `flake.safix.*` | `secretspec.toml`, profiles, `extends`, scopes |
| Storage and encryption | sops and raw age in git, audience-derived recipients, hybrid post-quantum recipients | delegated to the provider |
| Access policy | users, machines, services, groups, `sharedWith`, drift findings | none; scopes are "secret minimization, not an authorization boundary" |
| Host delivery | own installer at activation, templates, early-user secrets | proposal only |
| Process delivery | `safix get` only | `run`, `export --format shell\|dotenv\|json\|gha`, `as_path` files, output redaction |
| Generation | sandboxed scripts with dependencies, prompts and validation | fourteen in-process types (password, ssh, wireguard, x509, jwk, age identity, ...) |
| Rotation | policies, `rotate --due`, timer | none |
| Sync with other stores | two-way with conflict judgment for five targets | one-way `import`; two-way is a stated non-goal |
| Machine-readable output | stable refusal codes, no JSON | `check --json`, `--explain`, `config show --json`, published JSON Schemas |
| Non-Nix consumers | none | the whole product |
| Typed access | `safix-core` library | `declare_secrets!` macro, eleven SDKs, conformance suite |
| Assurance | VM tests, severity drills, cargo-deny and audit, pinned tool paths | two fuzz targets, cross-SDK conformance fixtures with canaries, no cargo-deny found |

## What safix lacks that secretspec does well

1. A process-scoped delivery verb.
   safix has no way to give a development shell, a one-off command or a CI job its secrets except piping `safix get`.
   secretspec's `run` injects environment variables, materializes `as_path` values as `0400` files that are removed when the child exits, optionally in memory through memfd (`secretspec/src/file_lease.rs:115-200`), and can narrow the set with a scope.
2. Value-free machine-readable reports.
   `check --json` and `check --explain` print each secret's status without its value, against a published schema (`schema/resolution-report.schema.json`).
   safix's findings are already typed and carry `fails()`, but only prose reaches the terminal.
3. Onboarding from what a project already has.
   `init --from dotenv://.env` writes declarations from an existing file, `check` prompts for each missing required value and prints the write target first, and `import --delete-source` verifies by readback before removing the source.
   safix reserves the verb `import` for this and has not built it.
4. Generator presets.
   A declaration such as `type = "wireguard_private_key"` with `generate = true` replaces a script.
   safix's sandboxed script contract is more general, and the common cases are still written by hand each time.
5. Reach beyond Nix.
   Applications in any language read the same contract.
6. A reason and a local audit trail.
   `require_reason = "agents"` demands a `--reason` when a coding agent is the caller, and the audit log is configured only in user config "so a cloned repository cannot redirect or silence your audit log" (`docs/.../reference/configuration.mdx:746-755`).
7. Fuzzing of hand-written parsers and a conformance runner that rejects any transcript containing a canary value.
8. Shell completions with dynamic secret names, and `#:schema` editor support for the declaration file.

## What secretspec does that safix should not copy

- Provider breadth at the cost of posture: `bws` and `passbolt` put the secret value on argv (`secretspec/src/provider/bws.rs:293`, *checked*; `passbolt.rs:594`), the dotenv provider writes with the process umask (`dotenv.rs:325`, *checked*), and several provider CLIs are resolved from `PATH`.
- A resolver protocol with no peer authentication ("Nothing in resolver initialization authenticates a caller", `secretspec-ipc/src/connection.rs:3-4`).
- An SDK fleet; one external provider reaches the same languages.
- A value cache.

One of its stated rules matches a safix decision: the NixOS proposal stores no hash of a value for change detection, because a low-entropy secret could be guessed from it (`nixos.md:288-309`).

## Candidates for safix

1. `safix run [<user>] [--only <name>...] -- <command>`: decrypt the named entries, export them to one child process, and place file-shaped entries in the existing memory-backed staging root, removed when the child exits.
   The tradeoff is that a process environment is readable by the same uid; the help text should say so, as secretspec's `SECURITY.md` does.
2. `safix check --json` and `safix list --json`, with the schema committed beside the refusal codes.
3. A secretspec external provider: a claim file plus a `safix provider` endpoint speaking `secretspec.provider/1`, so a project that uses secretspec resolves from safix custody.
   The cheaper first step is to test whether secretspec's `sops://` provider can read a safix-governed file as it stands; its path template is `{project}/{profile}` and safix's directories are audiences, so this is unverified.
4. Generator presets in the Nix surface that expand to reviewed scripts inside the existing sandbox.
5. The reserved `import` verb, from a dotenv file one entry at a time, with readback verification before the source is deleted.
6. Fuzz targets for `age_header`, `base64`, the mount table reader and the sops metadata reader.
7. `--reason` recorded in a user-owned audit log for `get`, `view` and `run`.
8. Shell completions with entry names.

If systemd credentials are revisited, the generation directory with an atomic `current` symlink and the staleness policies in `nixos.md:311-405` are a worked design to read first.

## Two findings about safix from the mapping pass

- The first-secret tutorial's `flake.nix` declares no `safix.lib` flake output and its later steps run `safix fix`, `safix set` and `safix check` without `--entry` (`docs/tutorials/first-secret.md:27-36,146-198`), while the command evaluates `.#safix.lib.*` (`crates/safix-core/src/nix.rs:86-97`).
  Read from source, those steps would refuse; this was not run, and no check covers the tutorial.
- No darwin consumption module is published; only `nixosModules` and `homeModules` are, although the command is built for aarch64-darwin.
