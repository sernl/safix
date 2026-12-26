# Proposal

## Why

Workloads on AWS read their secrets from Secrets Manager or Parameter Store, and teams copy values between those and safix by hand.
Both are reached through the AWS CLI the operator already authenticated, so safix can converge them through the shared engine without holding an AWS credential.

## What Changes

- Two store targets, `aws-secrets-manager` and `aws-parameter-store`, declared under `flake.safix.awsSecretsManager` and `flake.safix.awsParameterStore` with a region, a profile, an endpoint, a listing prefix and mappings naming one secret or parameter, in the four modes the other store targets take.
- A value reaches the CLI only as `file:///dev/stdin`, its standard input.
  The CLI reads that file in text mode and turns a carriage return into a newline, so a value holding one is refused with the new `safix::secret_store_value_altered` before anything is sent, and the CLI runs with `PYTHONUTF8=1`.
- A create is conditional on the service (`create-secret`, `put-parameter` without `--overwrite`) and a name another writer took is refused.
  A change is preceded by a recheck of the version this run read; neither service offers check-and-set on a change, so the guide says the recheck narrows the race with another writer and does not close it.
- A Secrets Manager answer about any secret but the one named, as a partial ARN resolves, is refused as ambiguous.
- No mode deletes a secret, a parameter or a version.

## Impact

- `crates/safix-core/src/secret_store/aws.rs`, `secret.rs`, `error/`.
- `modules/flake/safix/secret-stores.nix`; `modules/flake/checks/secret-stores.nix`, `integration.nix`; `modules/flake/rust.nix`.
- `crates/safix/tests/aws.rs`, `aws_cli.rs`, `support/aws-stub.rs`, `harness/mod.rs`.
- `docs/guides/secret-servers.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`, `docs/concepts/threat-model.md`.
- The services themselves are unobserved: the CLI was observed against moto, a local emulator.
