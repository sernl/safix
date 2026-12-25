# Proposal

## Why

Workers and other Cloudflare services bind to secrets in an account's Secrets Store, and people copy values into it by hand.
Cloudflare never returns a stored value, so safix cannot compare, pull or confirm one.
Its API creates a secret by name and changes one by id in separate requests, and a create of a name that exists is refused, which is enough to copy a value in without ever overwriting another writer's.

## What Changes

- One store target, `cloudflare`, declared under `flake.safix.cloudflare` with mappings naming an account, a store, a secret and its scopes, whose only mode is `backup`: it creates a name the store does not have and replaces none.
  The other three modes are refused at evaluation with the reason and at run time with `safix::secret_store_mode_refused`.
- The create is `POST /accounts/{account}/secrets_store/stores/{store}/secrets`, and the error `secret_name_already_exists` is the only answer read as a name that exists.
  The API reference does not document that error; two published reports of running it do, and the guide says so.
- `safix audit cloudflare` reads every page of the store's names: an absent name is diverged, and one that exists is unjudgeable.
- The requests run through `curl` the way the `fly` target's do, with the token imported by curl from `CLOUDFLARE_API_TOKEN`.
- A Worker's own secrets get no target, because that API replaces unconditionally and returns no value; the guide shows the pipe a user composes instead.

## Impact

- `crates/safix-core/src/secret_store/cloudflare.rs`, `secret_store/mod.rs`, `target_report.rs`, `bridge.rs`.
- `modules/flake/safix/cloudflare.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/cloudflare.nix`; both report schemas.
- `crates/safix/tests/cloudflare.rs`, `support/curl-stub.rs`, `harness/mod.rs`; `crates/safix/src/usage.rs`.
- `docs/guides/cloudflare-secrets-store.md` and the reference pages.
- Cloudflare itself is unobserved.
