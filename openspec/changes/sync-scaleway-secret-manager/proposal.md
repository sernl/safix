# Proposal

## Why

Workloads on Scaleway read their secrets from its Secret Manager, and teams copy values between it and safix by hand.
The Scaleway CLI the operator already configured reads a value as the bytes of a named file, which may be its standard input, so safix can converge the two through the shared engine without holding a Scaleway API key.

## What Changes

- One store target, `scaleway-secret-manager`, declared under `flake.safix.scalewaySecretManager` with a project, a region, a profile, a listing prefix and mappings naming a path and a name, in the four modes the other store targets take.
  A target with mappings and no project or no region is refused at evaluation and at run time.
- The service addresses a secret by an id, so the path and name are looked up, and more than one secret holding both is refused, again after a create and before a value is sent.
- A value reaches `scw` only as `data=@/dev/stdin`, exact for any bytes; over 65536 bytes it is refused before a secret is created.
- A secret whose versions expire once accessed is refused without being read.
- The service accepts no condition on a new version; a write is preceded by a recheck of the revision this run read, and the guide states the race.
- Every write is read back by revision.
- The CLI's refusal of a malformed secret key, which quotes the key, is not relayed.
- No mode deletes or disables a secret or a version.

## Impact

- `crates/safix-core/src/secret_store/scaleway.rs`, `cloud.rs`, `mod.rs`, `target_report.rs`, `bridge.rs`, `error/`.
- `modules/flake/safix/cloud-secret-stores.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/cloud-secret-stores.nix`, `integration.nix`; `modules/flake/rust.nix`; both report schemas.
- `crates/safix/tests/scaleway_secret_manager.rs`, `support/scw-stub.rs`, `support/cloud_stub/mod.rs`, `harness/mod.rs`.
- `docs/guides/cloud-secret-stores.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- The service and the real CLI are unobserved: the interface was read in scaleway-cli 2.62.0's source and tested against a stand-in.
