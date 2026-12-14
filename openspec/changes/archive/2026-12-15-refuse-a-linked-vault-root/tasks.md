# Tasks

## 1. The vault root

- [x] 1.1 Route a vault root named by `SAFIX_VAULT_ROOT` through the walk `SAFIX_REPO_ROOT` uses, refusing a link on it with `safix::storage_path_unwalkable` and the resolved path, taking an unlinked name in canonical form, and treating an empty value as unset; give the refusal's prose the vault's variable.
  Verify `cargo test -j 2 -p safix --test root_links -- a_vault_root`.
  Done: passed; `list`, `get`, `set` and `check` each refuse naming the root as given, the link and the resolved path, print no value, and change neither repository, while `list` with the resolved path succeeds.
  Drill: passing the named path through unwalked turned it red with "list succeeded"; restored by undoing that one edit.
- [x] 1.2 Show that links inside the vault are still refused.
  Verify `cargo test -j 2 -p safix --test storage_links`.
  Done: 9 passed, including `a_vault_write_refuses_storage_behind_a_link_or_inside_git` and `a_vault_read_refuses_storage_behind_a_link_or_inside_git`.

## 2. Documentation and checks

- [x] 2.1 Document the refusal in `docs/reference/environment.md`, `docs/reference/refusals.md` and `docs/guides/vault.md`.
- [x] 2.2 Verify `openspec validate refuse-a-linked-vault-root --strict`.
  Done: valid.
- [x] 2.3 Verify `cargo test -j 2 -p safix-core --lib` and `cargo test -j 2 -p safix --test root_links --test vault_workspace --test vault_lock_bump --test vault_migration --test vault_reads --test vault_commit_ordering --test vault_invariants`.
  Done: 799 passed in the library; 4, 7, 4, 5, 4, 2 and 4 passed in the targets, none failed.
