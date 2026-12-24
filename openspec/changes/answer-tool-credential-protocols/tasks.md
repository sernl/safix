# Tasks

## 1. The protocols

- [x] 1.1 Establish each protocol from its tool's documentation and source: the AWS CLI's `credential_process` documentation, the Cargo Book's credential provider protocol and `cargo`'s `src/util/credential/process.rs` (argument vector `[path, "--cargo-plugin"]`, configured words in the request's `args`, the hello `{"v":[1]}`, the error kinds), and Terraform's credentials helper documentation (`get`, `store`, `forget`, the `TF_TOKEN_` spelling of a host).
- [x] 1.2 Build the answers and the variable names in the library and test them on their own.
  Verify `cargo test -j 2 -p safix-core --locked --lib deliver`.
  Done: 39 passed, among them the `deliver::credential` tests, on the final code.

## 2. The command

- [x] 2.1 Answer each protocol through the binary from declared entries, decrypting only the entry asked for, after an access record with the verb `credential`.
  Verify `cargo test -j 2 -p safix --locked --test credential_helpers`.
  Done: 7 passed on the final code, playing each tool's side: AWS's JSON and its refusal, a terminal refused before any record, Cargo's hello, `get`, `not-found`, `operation-not-supported` for a login carrying a token, a refusal as `other`, words from the command line, and Terraform through a link of the helper's name with `get`, `{}` and `store` refused.
- [x] 2.2 Recorded, not observed: none of `aws`, `cargo` or `terraform` was run against the helpers; the tests are faithful to the protocol as the sources in 1.1 state it.

## 3. Documentation and checks

- [x] 3.1 State the helpers, their configuration and what each exposes in `safix credential -h`, the reading-values reference, the command table, the process-delivery guide, the threat model, the access-log concept and the refusal table, and add `credential` to the access-log record schema.
- [x] 3.2 Verify `openspec validate answer-tool-credential-protocols --strict`.
