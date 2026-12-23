# Tasks

## 1. The allowlist

- [x] 1.1 Set `SOPS_AZKV_ALLOWLIST=none` beside `SOPS_HC_VAULT_ALLOWLIST=none` in every sops child where the operator left it unset or empty, and pass an operator's value through.
  Verify `cargo test -p safix --locked --test sops_environment`.
- [x] 1.2 Name the variable in `docs/reference/environment.md`, with the statement that sops 3.13.3 does not read it.
