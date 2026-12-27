# Tasks

## 1. The targets

- [x] 1.1 Register `vercel` and `cloudflare-worker` with their Nix options, `safix.toml` tables, reserved words, schemas and refused modes.
- [x] 1.2 List a project's variables and create an absent one, refusing an overlap, an incomplete listing and every answer that is not understood.
- [x] 1.3 Stage a secret in a new version of a Worker, check the version, and confirm the run's versions once after the last write.
- [x] 1.4 Report a staged version in prose and under `--json`, and tell deployed, staged and absent names apart in an audit.

## 2. Tests

- [x] 2.1 Verify `cargo test -p safix --locked --test vercel --test cloudflare_worker` against the stub, and the suites of the neighbouring targets.
- [x] 2.2 Verify `cargo test -p safix-core --locked --lib` for the adapters, the declaration file and the engine.
- [x] 2.3 Verify the refusal, mode, declaration-file, schema and guide-snippet checks.

## 3. Documentation

- [x] 3.1 Write both guides, the CLI reference, the option and refusal rows, the environment entries and the threat-model sentences.
- [x] 3.2 Correct the reasons given for ConfigMaps, a Worker's own secrets and invented prompt answers, and say why GitHub Actions, Dependabot and Netlify have no target.
- [x] 3.3 Verify `openspec validate stage-worker-secrets-and-create-vercel-variables --strict`.
