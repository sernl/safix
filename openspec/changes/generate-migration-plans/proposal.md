# Proposal

## Why

Moving a fleet off agenix, agenix-rekey or sops-nix starts with a plan naming every source, its audience and where it lands.
Writing that plan by hand means reading each tool's configuration the way the tool reads it, and every key a person maps by eye is a chance to widen or narrow an audience without noticing.
Each of the three tools already states, in Nix, exactly who every file is encrypted to.

## What Changes

- `safix migrate plan --from agenix|agenix-rekey|sops-nix --out <dir>` reads the tool's configuration and writes `plan.json` (a declared plan), `declarations.nix`, and `declarations.toml` when every audience is people and no entry names a path.
  It replaces no file and decrypts nothing.
- agenix: the rules file's `publicKeys`, and with `--hosts` or `--flake` each enabled `age.secrets` entry's name, file, path, mode, owner and group.
  agenix-rekey: `hostPubkey`, `masterIdentities`, `extraEncryptionPubkeys`, `storageMode`, each `rekeyFile`, `intermediary` and generator.
  sops-nix: each `sops.secrets` entry with its audience read from the SOPS file's metadata, and `.sops.yaml` anchors to name a key in a refusal.
- Every key becomes a subject named by a subjects file (`[users.<n>] keys`, `[machines.<n>] key`, `[groups.<n>] members`), by the host whose key it is, or by `--holder` for master identities; names sharing a key are one subject; a key nothing names is refused with every secret using it.
- Each entry is held by one person and granted to every other subject, with a group granted in place of its members when all are in the audience.
- agenix-rekey's built-in generators map to typed generators, carrying their `tags`; agenix's `symlink = false` becomes `delivery = "copy"`; what has no equivalent (generator scripts, dependencies, `armor`, derived rekeyed files, sops-nix templates, `uid`/`gid`) is reported and commented, never silently dropped.
- A flake's store copies are traced back to the flake's own files under any store directory, and relative paths are resolved before nix reads them.
- `checks.safix-migrate-plan-declarations` evaluates the declarations generated from each tool's documented example through `mkVault`; `checks.safix-example-walk-migrating-from-agenix` runs the guide's agenix walk.
- The rules file is evaluated with `restrict-eval` confined to its repository and no search path; a hosts file with nix's defaults; a flake in pure flake mode.
- `safix migrate -h`, the grammar and completion tables, the migration-plan reference, the migration guide and the threat model describe the verb.

## Impact

- New public module `safix_core::migrate::generate` (`Tool`, `Hosts`, `Request`, `run`).
- `crates/safix-core/src/migrate/generate.rs` (new).
- `crates/safix/src/main.rs`, `grammar.rs`, `usage.rs`.
- `docs/reference/migration-plan.md`, `docs/guides/migrating-from-sops-nix-and-agenix.md`, `docs/concepts/threat-model.md`.
- `crates/safix/tests/migrate_plan.rs` (new).
