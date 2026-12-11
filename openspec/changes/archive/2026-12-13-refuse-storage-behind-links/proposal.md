# Proposal

## Why

Since 0.4.0, a verb that writes follows a symbolic link on the way to a stored file.
With `secrets`, or `secrets/safix`, replaced by a link to a directory outside the repository, `safix set alice wifi-psk` had sops write 1676 bytes of ciphertext outside the repository; only then did `git add` refuse with "beyond a symbolic link", `set` exited 1, and the ciphertext stayed outside.
Every other verb resolves paths through the same `Workspace` helpers, so `generate`, `fix`, `import`, `edit` and `enroll` write through such a link, and `get`, `run`, `env`, `view`, `list`, `audit` and `sync` read through it.
A repository is input an operator may have cloned from someone else, so a link planted in it must not make safix read or write outside it, and a `.git` component must never be a storage location.
`check` already reports such a path as `safix::check::storage_root_unwalkable` without reading through it; no other verb does.

## What Changes

- One component walk, in `Workspace` path resolution, shared by every read and write and by `check`.
  It walks a repository-relative or vault-relative path from its root with `symlink_metadata`, so no link is followed to find out, and stops at the first component that is a symbolic link, is named `.git`, or is empty, `.` or `..`.
  A component that does not exist yet passes, since a writer creates it; the names below it are still judged, so a placement under a `.git` that does not exist yet is refused too.
- `Workspace::absolute` and `Workspace::vault_absolute` become fallible and walk; there is no unchecked form outside `workspace.rs`, so the compiler found every caller.
  `read_relative`, `read_vault_relative` and `stage_vault_rules` walk through them.
- A walk that stops refuses with the new stable code `safix::storage_path_unwalkable`, naming the root (repository or vault), the path, and the component that stopped it.
- Every verb that writes first calls `Workspace::refuse_unwalkable_storage`, which walks every path the declarations name under either root and the policy beside them, before any subprocess runs and before any staging root is created: `set` (and `set --missing`, the bridge's transfers and `import`'s writes, which use its path), `generate` (and `rotate`, which runs it), `edit`, `fix`, `import` and `enroll`.
  So a run that would have to refuse part-way through its writes refuses before the first, and nothing is minted, encrypted or written.
- `set::refuse_bad_repository_state`, the preflight every committing verb runs, walks each path it is handed before git runs; `adduser`, `group`, `rotate` and `init` are covered by it for the declaration files they edit.
- `generate` walks every output, definition record and stamp record it will write before minting.
- `check::fenced` calls the shared walk over the same path set `refuse_unwalkable_storage` uses, now including each file `check` reads (documents, public outputs, definition, stamp and audience records, governed files, and under a vault the readable-layout paths a migration moves), and keeps reporting rather than refusing.
- A `safix.toml` found at the repository root that is a symbolic link is refused with the same code, before it is read.

### A stored file that is itself a link

The last component is walked like the rest, so a governed file that is a symbolic link is refused.
What each writer did with one before this change, which is why the outcome is made uniform rather than left to the writer:

- `set`, `generate`, `stamps::touch` and the raw age audience record write a candidate beside the target and rename it over the target, which replaces the link with a regular file; `set` first copies the existing file through the link into its candidate.
- `fix` runs `sops updatekeys` on the path, and sops opens the file by path, so it follows the link (not observed in a run; read from how sops opens a file).
- `fix`'s write of the vault `.gitignore`, the vault's scratch rules file, the policy's `.sops.yaml.new` staging file, `enroll`'s edit of a nix declaration, and the declaration file's `.proposed` candidate use `std::fs::write`, which follows the link.
- Every reader follows it.

No documented behaviour depends on a stored file being a link.

### Sites outside the storage roots

- The recipient policy, `.sops.yaml` and its `.sops.yaml.new` staging file, at the repository root: walked, because both are written there and a planted `.sops.yaml.new` link would carry the write outside.
- The nix declaration files `adduser`, `group`, `rotate` and `enroll` edit: walked, through `Workspace::absolute` and the preflight.
- The declaration file, `safix.toml`, and its `.proposed` candidate: walked when they sit under the repository root, at discovery and in the writer, so a linked `safix.toml` is refused before it is read; its `extends` already refuse a target that resolves outside the repository.
  A declaration file named by the operator through the entry-file setting may sit outside the repository by design, and is not walked.
- The vault's `.gitignore` and scratch rules file: walked from the vault root.
- The vault root itself: not walked.
  It is named by the declarations or by `SAFIX_VAULT_ROOT` and must already be a git repository's top level; a flake's declarations are code the operator evaluates, and the threat model says so.
- The access log, the user configuration, the completion cache and the provider roots file: outside the repository, each with its own ownership and link checks already; unchanged.
- Staging roots: outside the repository, on a mount the operator's runtime directory names, with their own checks; unchanged.
- `safix migrate`: writes where the plan the operator passes names, which may be outside the repository by design, refuses to overwrite an existing destination, and does not resolve through `Workspace`; unchanged.

### The window between the walk and the open

The walk and the read or write after it are two steps, and the second opens the path again, so a process that replaces a component between them can still redirect it.
The threat model already excludes anything running as the operator, or as root, from what safix protects against, and only such a process can rewrite the operator's working tree; so a concurrent local writer in the repository is out of scope.
The locked `rustix` carries the `fs` feature, so `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` is reachable under `forbid(unsafe_code)` on Linux, but it would cover only safix's own final open: sops writes each candidate and `sops updatekeys` rewrites each document by path in its own process, and git stages by path, so the window stays open for the bytes that matter.
It is not used, and the residual is stated in the threat model instead.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `safix-cli`: every verb refuses a stored path that passes through a symbolic link, a `.git` directory or a non-plain component, before anything is minted, encrypted, written or read.

## Impact

- `crates/safix-core/src/workspace.rs`, `check.rs`, `set.rs`, `generate.rs`, `fix.rs`, `edit.rs`, `import.rs`, `enroll/mod.rs`, `enroll/proof.rs`, `adduser.rs`, `group.rs`, `init.rs`, `rotate.rs`, `bridge.rs`, `age_audience.rs`, `stamps.rs`, `deliver/mod.rs`, `provider/session.rs`, `declaration_file/mod.rs`, `declaration_file/edit.rs`, `error/mod.rs`, `error/code.rs`, `error/prose.rs`; `crates/safix/src/main.rs`, `picker/mod.rs`; `crates/safix/tests/storage_links.rs`.
- `Workspace::absolute` and `Workspace::vault_absolute` now return `Result<PathBuf>`, a change to the library's public signature.
- A tree whose storage passes through a link or into `.git` is refused by every verb after upgrading, which is the point; `check` names the component.
- `docs/reference/refusals.md`, `docs/concepts/threat-model.md`, `docs/concepts/storage-layout.md`.
