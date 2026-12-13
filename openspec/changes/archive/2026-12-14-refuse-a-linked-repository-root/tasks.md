# Tasks

## 1. The root

- [x] 1.1 Walk a root named by `SAFIX_REPO_ROOT` for links in `Git::repository_root`, refuse one with `safix::storage_path_unwalkable` carrying the resolved path, take an unlinked one in canonical form, and treat an empty value as unset.
  Verify `cargo test -j 2 -p safix --test root_links -- a_root_named`.
  Done: passed; `list`, `get`, `set`, `import --declare` and `check` each refuse naming the root as given and as resolved, and change neither the tree nor the history.
  Drill: making the link test always false turned it red with "list succeeded"; restored by undoing that one edit.
- [x] 1.2 Show that a working directory named through a link, with the variable unset, works for `set`, `list`, `get` and `init`.
  Verify `cargo test -j 2 -p safix --test root_links`.
  Done: 3 passed.
  They exercise git's resolved answer, which the code before this change already used, so they guard the behaviour the macOS report asked about rather than a defect it found.

## 2. No empty component in a refusal

- [x] 2.1 Have the walk report an absolute or empty path, or one with an empty component, whole as `NotRelative`, and guard the prose so an empty component or such a path is never named as a component.
  Verify `cargo test -j 2 -p safix-core --lib -- error:: workspace::`.
  Done: 12 passed, one new (`an_unwalkable_path_never_names_an_empty_component`) and one extended (`the_walk_stops_at_links_git_and_non_plain_components`).
  Drill: forcing the prose to treat every `at` as a component turned the new test red with "/private/repo/safix.toml under the repository root /repo passes through , which is not a relative path of plain names", the message the report quoted; restored by undoing that one edit.

## 3. Documentation and checks

- [x] 3.1 Document the refusal in `docs/reference/environment.md` and `docs/reference/refusals.md`.
- [x] 3.2 Verify `cargo clippy -j 2 -p safix-core -p safix --test root_links --test storage_links -- --deny warnings` and `openspec validate refuse-a-linked-repository-root --strict`.
  Done: clippy clean for `safix-core` (library and tests) and for those test targets; the change is valid.
- [x] 3.3 Verify `cargo test -j 2 -p safix-core --lib` and `cargo test -j 2 -p safix --test root_links --test storage_links --test import --test init --test declaration_file --test harness_check --test vault_invariants`.
  Done: 792 passed in the library; 11, 4, 11, 5, 3, 9 and 4 passed in the targets, none failed.
