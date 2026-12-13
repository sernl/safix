## ADDED Requirements

### Requirement: The repository root is one resolved naming, and one named through a link is refused

The repository root SHALL be the path git reports, which is resolved.
A root named by `SAFIX_REPO_ROOT` SHALL be refused with `safix::storage_path_unwalkable` when any component of it is a symbolic link, naming the root as given, the link, and the path it resolves to, and SHALL otherwise be taken in its canonical form.
A `storage_path_unwalkable` refusal SHALL never name an empty component, and SHALL name a path that is absolute or empty, or holds an empty component, whole.

#### Scenario: A repository root named through a link is refused

- **WHEN** `SAFIX_REPO_ROOT` names the repository through a symbolic link, as `/tmp/x` does on macOS where git reports `/private/tmp/x`
- **THEN** `list`, `get`, `set`, `import --declare` and `check` exit non-zero with `safix::storage_path_unwalkable`, naming the root as given and the path it resolves to, and telling the operator to set `SAFIX_REPO_ROOT` to that path
- **AND** the working tree, the commit history and the declarations are unchanged

#### Scenario: A working directory named through a link uses the resolved root

- **WHEN** `SAFIX_REPO_ROOT` is unset and the working directory is a symbolic link to a repository's root
- **THEN** `set`, `list`, `get` and `init` behave as they do from the resolved path, and what they write lands in the repository

#### Scenario: A path that is not relative is named whole

- **WHEN** a path the walk is handed is absolute, or holds an empty component
- **THEN** the refusal says the whole path is not a relative path of plain names, and names no component to replace
