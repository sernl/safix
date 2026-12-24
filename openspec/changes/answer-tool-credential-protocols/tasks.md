# Tasks

## 1. The protocols

- [x] 1.1 Establish each protocol from its tool's documentation and source: the AWS CLI's `credential_process` documentation, the Cargo Book's credential provider protocol and `cargo`'s `src/util/credential/process.rs` (argument vector `[path, "--cargo-plugin"]`, configured words in the request's `args`, the hello `{"v":[1]}`, the error kinds), and Terraform's credentials helper documentation (`get`, `store`, `forget`, the `TF_TOKEN_` spelling of a host).
- [x] 1.2 Build the answers and the variable names in the library and test them on their own.
  Verify `cargo test -j 3 -p safix-core --locked --lib deliver`.
  Done: 44 passed, among them the `deliver::credential` tests, on the final code.

## 2. The command

- [x] 2.1 Answer each protocol through the binary from declared entries, decrypting only the entry asked for, after an access record with the verb `credential`.
  Verify `cargo test -j 3 -p safix --locked --test credential_helpers`.
  Done: 8 passed on the final code, playing each tool's side: AWS's JSON and its refusal, a terminal refused before any record, Cargo's hello, `get`, `not-found`, `operation-not-supported` for a login carrying a token, a refusal as `other`, words from the command line, and Terraform through a link of the helper's name with `get`, `{}` and `store` refused.
- [x] 2.2 The real `cargo` was run against `safix --cargo-plugin` with a loopback registry stand-in, in `cargo_itself_gets_a_registry_token_from_safix`, and passed. The AWS CLI 2.36.31 of the locked nixpkgs was run by hand in a network namespace with only a down loopback: `aws configure export-credentials --profile <p> --format process` ran a configured `credential_process` and printed its keys, so an offline test of `safix credential aws` through the real CLI is possible; it is not added, because it would put awscli2 in the integration suite's closure. Terraform was not run: its helper is called on a registry request, which needs a TLS service-discovery host, so the Terraform helper stays tested by playing the protocol.

## 3. Documentation and checks

- [x] 3.1 State the helpers, their configuration and what each exposes in `safix credential -h`, the reading-values reference, the command table, the process-delivery guide, the threat model, the access-log concept and the refusal table, and add `credential` to the access-log record schema.
- [x] 3.2 Verify `openspec validate answer-tool-credential-protocols --strict`.
