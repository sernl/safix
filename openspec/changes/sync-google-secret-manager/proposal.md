# Proposal

## Why

Workloads on Google Cloud read their secrets from Secret Manager, and teams copy values between it and safix by hand.
The Google Cloud CLI the operator already authenticated reads a value from standard input and answers with exact bytes, so safix can converge the two through the shared engine without holding a Google credential.

## What Changes

- One store target, `google-secret-manager`, declared under `flake.safix.googleSecretManager` with a project, a location, an account, a listing prefix and mappings naming one secret, in the four modes the other store targets take.
  A target with mappings and no project is refused at evaluation and at run time.
- A value reaches `gcloud` only as `--data-file=-`, and is read back as base64 from `versions access`.
- Every answer is asked for as `json[private]`, because `gcloud` copies any other output into its log file.
- A create is conditional on the service.
  A change is preceded by a recheck of the latest version; adding a version accepts no condition, so the guide says the recheck narrows the race with another writer and does not close it.
- Every write is read back by version number, and a mismatch is the new `safix::secret_store_write_unverified`.
- A value over 65536 bytes is the new `safix::secret_store_value_too_large`, before anything is created.
- No mode deletes, disables or destroys a secret or a version.

## Impact

- `crates/safix-core/src/secret_store/google.rs`, `cloud.rs`, `mod.rs`, `target_report.rs`, `bridge.rs`, `error/`.
- `modules/flake/safix/cloud-secret-stores.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/cloud-secret-stores.nix`, `integration.nix`; `modules/flake/rust.nix`; both report schemas.
- `crates/safix/tests/google_secret_manager.rs`, `support/gcloud-stub.rs`, `support/cloud_stub/mod.rs`, `harness/mod.rs`.
- `docs/guides/cloud-secret-stores.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- The service and the real CLI are unobserved: the interface was read in google-cloud-sdk 591.0.0's source and tested against a stand-in.
