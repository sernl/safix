# Tasks

## 1. The targets

- [x] 1.1 Register `aws-secrets-manager` and `aws-parameter-store` with their Nix options, reserved words and schemas.
- [x] 1.2 Read and write through the CLI with the value as `file:///dev/stdin`, a conditional create and a version recheck before a change.
- [x] 1.3 Refuse a carriage return and a partial-ARN answer.

## 2. Tests

- [x] 2.1 Verify `cargo test -j 3 -p safix --locked --test aws` against the stub.
  Done: 10 passed, including a name another writer created between the read and the create, on both services.
- [x] 2.2 Verify `cargo test -j 3 -p safix --locked --test aws_cli` against moto 5.2.3, and build `checks.safix-aws-cli`.
  Done: the check built, 7 passed, including the CLI turning a carriage return into a newline and safix refusing such a value.
- [x] 2.3 Read every write back by the version it made, and run a write to Parameter Store with `AWS_MAX_ATTEMPTS=1`.
  Verify `cargo test -j 8 -p safix --locked --test aws --test aws_cli`.
  Done: 11 and 7 passed, including a service that keeps another value than the one sent, on both services.
  Recorded, not observed: `checks.safix-aws-cli` was not built again after this task.

## 3. Documentation

- [x] 3.1 Write the guide section, the CLI reference, the refusal rows, the environment entry and the threat-model sentence.
- [x] 3.2 Verify `openspec validate sync-aws-secrets-manager-and-parameter-store --strict`.
  Done: valid.
