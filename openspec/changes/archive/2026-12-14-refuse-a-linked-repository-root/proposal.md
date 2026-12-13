# Proposal

## Why

With `SAFIX_REPO_ROOT` naming the repository through a symbolic link, as `/tmp/x` does on macOS where git reports `/private/tmp/x`, `safix import --declare` refused with "passes through , which is not a plain name".
`Git::repository_root` returned the variable unchanged while the declaration file was found under its canonical path, so the relative path between them was computed across two namings of one directory, came out absolute, and its empty first component was formatted into the refusal.
A root reached through a link is one the storage walk would refuse anyway, but the refusal named nothing true and did not say what to do.

## What Changes

- A repository root named by `SAFIX_REPO_ROOT` is walked from the filesystem root with `symlink_metadata`; when a component is a symbolic link, every verb refuses with `safix::storage_path_unwalkable`, naming the root as given, the link, and the path it resolves to, and telling the operator to set `SAFIX_REPO_ROOT` to that path.
- A root named without a link is taken in its canonical form, the naming git itself answers with, so no path safix derives later meets a second naming of the same directory.
- An empty `SAFIX_REPO_ROOT` counts as unset, as the environment reference already says of every variable.
- The walk names a path that is absolute or empty, or that holds an empty component, whole as not a relative path of plain names, and the refusal's prose never formats an empty component or names such a path as a component to replace.
- A working directory named through a link, with the variable unset, is unchanged: git reports the resolved root and every verb uses it.

## Impact

- `crates/safix-core/src/git.rs`, `workspace.rs`, `error/mod.rs`, `error/prose.rs`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`.
- Tests in `crates/safix/tests/root_links.rs` and the core unit tests.
