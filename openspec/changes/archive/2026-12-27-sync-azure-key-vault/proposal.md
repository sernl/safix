# Proposal

## Why

Workloads on Azure read their secrets from Key Vault, and teams copy values between it and safix by hand.
The Azure CLI the operator already signed in reads a value from a named file, which may be its standard input, so safix can converge the two through the shared engine without holding an Azure credential.

## What Changes

- One store target, `azure-key-vault`, declared under `flake.safix.azureKeyVault` with a vault, a subscription, a listing prefix and mappings naming one secret, in the four modes the other store targets take.
  A target with mappings and no vault is refused at evaluation and at run time.
- A name Key Vault does not admit, and two names differing only in case, are refused at evaluation.
- A value reaches `az` only as `--file /dev/stdin --encoding utf-8`.
  The CLI reads that file in text mode, so a value holding a carriage return or bytes that are not UTF-8 is refused before anything is sent.
- `az` runs with its encoding pinned to UTF-8 and its log file off, because the log file holds request and response bodies.
- The service accepts no condition on a create or a change; both are preceded by a recheck of what this run read, and the guide states the race.
- Every write is read back by version.
- No mode deletes, purges, recovers or disables a secret or a version.

## Impact

- `crates/safix-core/src/secret_store/azure.rs`, `cloud.rs`, `mod.rs`, `target_report.rs`, `bridge.rs`, `error/`.
- `modules/flake/safix/cloud-secret-stores.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/cloud-secret-stores.nix`, `integration.nix`; `modules/flake/rust.nix`; both report schemas.
- `crates/safix/tests/azure_key_vault.rs`, `support/az-stub.rs`, `support/cloud_stub/mod.rs`, `harness/mod.rs`.
- `docs/guides/cloud-secret-stores.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- The service and the real CLI are unobserved: the interface was read in azure-cli 2.91.0's source and tested against a stand-in.
