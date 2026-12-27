# Proposal

## Why

GitLab CI/CD variables and Heroku config vars were left out as stores that cannot be written safely.
Both give a stored value back, GitLab refuses to create a variable whose address is taken, and Heroku keeps the vars of every release and documents a conditional change.
That is enough for modes that never lose a value without saying so.
The Kubernetes target sends its patch without the version it read, so a change made between its read and its write is overwritten, although Kubernetes offers the condition.

## What Changes

- A `gitlab` target with `backup` and `gitlab-to-safix` for variables of projects and groups, on gitlab.com or another instance over https.
  The environment scope is part of the address, a variable is created raw, and `protected`, `masked` and `hidden` can be declared.
  `safix-to-gitlab` and `two-way` are refused with the reason.
- A `heroku` target with all four modes for config vars.
  The pushes of one app are one change, made on the condition of the `ETag` read just before it, and held to the app's releases afterwards.
- A Kubernetes patch carries the `resourceVersion` this run read, and a Secret that changed, appeared or went away since is refused.
- Two refusal codes: `safix::store_moved`, where nothing was written because the store changed since the read, and `safix::store_write_contested`, where a write was made and cannot be reported as the declared one.
- A store can ask for the pushes of a run that share something to be handed to it together.
- **BREAKING** `gitlab` and `heroku` become reserved words for mapping names.

## Impact

- `crates/safix-core/src/secret_store/{curl,gitlab,heroku,fly,cloudflare,create_only,mod}.rs`, `kubernetes.rs`, `endpoint.rs`, `converge.rs`, `target_report.rs`, `bridge.rs`, `declaration_file/stores.rs`, `error/`.
- `modules/flake/safix/{gitlab,heroku,store-targets,reserved}.nix`, their checks, the declaration file's fixtures and three schemas.
- `crates/safix/tests/{gitlab,heroku,kubernetes,kubernetes_cli}.rs`, the curl and kubectl stand-ins, help and completions.
- Two guides, the Kubernetes guide, the threat model and the reference pages.
- Neither GitLab nor Heroku is observed: both rest on published references, GitLab's source and stand-ins that answer as those say.
