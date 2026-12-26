# Proposal

## Why

AWS's SDKs, Cargo and Terraform each ask a helper program for a credential rather than only reading their environment, and a safix user had to wrap every invocation in `safix run` or copy the credential into the tool's own store.
secretspec ships integrations for the three; safix answers the same protocols without a second store, from entries already declared.

## What Changes

- `safix credential aws` prints AWS `credential_process` version 1 JSON from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and, when delivered, `AWS_SESSION_TOKEN`.
- `safix credential cargo`, and `safix --cargo-plugin` which is how Cargo starts a provider, serve Cargo's credential provider protocol v1: a `get` answers `CARGO_REGISTRY_TOKEN` for crates.io and `CARGO_REGISTRIES_<NAME>_TOKEN` for a named registry, or `not-found`; `login`, `logout` and anything else are answered `operation-not-supported`; a refusal is an `other` failure carrying its code.
  Under `--cargo-plugin` the words come from each request's `args`, which may begin with the global options.
- `safix credential terraform get|store|forget <host>`, and safix started through a link named `terraform-credentials-safix`, answer Terraform's credentials helper protocol from `TF_TOKEN_<host>`, or `{}`; `store` and `forget` are refused with `safix::credential_write_refused`.
- Each answer decrypts only the entry delivered under the variable the tool asked for, after an access record with the verb `credential` and the protocol in its `command` field; a terminal on standard output is refused with `safix::credential_to_terminal` before anything is decrypted.
- `--repository <dir>` finds the repository from a directory other than the one the tool started the helper in.
- No credential is stored: a tool's `login` is answered not supported or refused.

## Impact

- `crates/safix-core/src/deliver/credential.rs`, new; `deliver/mod.rs` (`selected_variables`), `access/mod.rs` (`Verb::Credential`), `error/{mod,code,prose}.rs`.
- `crates/safix/src/credential.rs`, new; `main.rs`, `delivery.rs`, `grammar.rs`, `usage.rs`, `Cargo.toml` (`zeroize`, already in the locked graph).
- `schema/access-log-record.schema.json`: the verb `credential`, which carries `entries` and `command`.
- `docs/guides/process-delivery.md`, `docs/reference/cli/reading-values.md`, `docs/reference/cli.md`, `docs/reference/refusals.md`, `docs/concepts/threat-model.md`, `docs/concepts/access-log.md`.
- `crates/safix/tests/credential_helpers.rs`, new.
