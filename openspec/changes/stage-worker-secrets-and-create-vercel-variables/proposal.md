# Proposal

## Why

Two stores that never return a value were left out although a value can be placed in them without overwriting another writer's.
Vercel refuses the create of a sensitive environment variable that exists.
Cloudflare lets a Worker's secret be added to a new version that is not deployed, so what the version contains can be checked before anybody uses it.
The published reasons for leaving out a Worker's own secrets, for refusing a ConfigMap and for comparing safix with clan's `--fake-prompts` did not hold as written.

## What Changes

- One store target, `vercel`, declared under `flake.safix.vercel` and `[vercel]`, whose only mode is `backup`: it creates a sensitive environment variable the project does not have.
  A variable is told apart by its name, its environments and its branch, and one shared environment is enough for it to exist.
- One store target, `cloudflare-worker`, declared under `flake.safix.cloudflareWorker` and `[cloudflare-worker]`, whose only mode is `backup`: it adds a secret to a new version of one Worker and deploys nothing.
  The new version is refused as a conflict unless it directly follows the deployed one and differs by that secret alone.
- The report of a staged value names the version and the command that deploys it, and `sync/1` carries both as `staged`.
- `safix audit cloudflare-worker` tells a secret that is deployed from one only an undeployed version has and from one that is nowhere.
- Five refusal codes for a Worker: `safix::worker_version_undeployed`, `safix::worker_secret_staged`, `safix::worker_binding_exists`, `safix::worker_stage_conflict` and `safix::worker_stage_unconfirmed`.
- **BREAKING**: `cloudflare-worker` and `vercel` are reserved words, so no mapping of any target may be named either.
- The guides give the reasons that hold: who reads a ConfigMap and how tools treat it, why GitHub Actions, Dependabot and Netlify have no target, and that safix has no option that answers prompts.

## Impact

- `crates/safix-core/src/secret_store/{cloudflare_worker,vercel,create_only,curl,mod}.rs`, `endpoint.rs`, `converge.rs`, `target_report.rs`, `error/`, `declaration_file/stores.rs`, `bridge.rs`.
- `modules/flake/safix/{cloudflare-worker,vercel}.nix`, `store-targets.nix`, `reserved.nix`, and the checks beside them; the declaration-file and both report schemas.
- `crates/safix/tests/{cloudflare_worker,vercel}.rs`, `support/curl-stub.rs`, `harness/mod.rs`; `usage.rs`, `render.rs`, `json/`.
- `docs/guides/{cloudflare-worker-secrets,vercel-environment-variables}.md` and the reference pages.
- Neither service is observed.
