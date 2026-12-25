# Proposal

## Why

Apps on Fly.io read their secrets from Fly's vault, and people copy values into it by hand.
Fly never returns a stored value, so safix cannot compare, pull or confirm one, and `fly secrets set` and `fly secrets import` replace an existing secret silently.
Fly's Machines API has one create that refuses a name that exists, which is enough to copy a value in without ever overwriting another writer's.

## What Changes

- One store target, `fly`, declared under `flake.safix.fly` with mappings naming an app and a secret, whose only mode is `backup`: it creates a name the app does not have and replaces none.
  The other three modes are refused at evaluation with the reason, and with the new `safix::secret_store_mode_refused` at run time.
- The create is `POST /v1/apps/{app}/secrets/{name}/create`, and its 409 is the only answer read as a name that exists, refused with the new `safix::secret_store_name_exists`.
  Any other failure of a create ends the run's creates.
- `safix audit fly` reads names alone: an absent name is diverged, and a name that exists is unjudgeable, because its value cannot be compared.
- The requests run through `curl --disable --config -`, with the value in the body on standard input.
  curl imports the token from `FLY_API_TOKEN` itself, which needs 8.3.0; an older curl is refused with the new `safix::secret_store_client_too_old`.
- An adapter can say that its store withholds values, so an audit reports an entry without a value as one it cannot compare.

## Impact

- `crates/safix-core/src/secret_store/fly.rs`, `secret_store/create_only.rs`, `secret_store/mod.rs`, `endpoint.rs`, `converge.rs`, `target_report.rs`, `bridge.rs`, `error/`.
- `modules/flake/safix/fly.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/fly.nix`, `integration.nix`; `modules/flake/rust.nix`; both report schemas.
- `crates/safix/tests/fly.rs`, `support/curl-stub.rs`, `harness/mod.rs`; `crates/safix/src/usage.rs`.
- `docs/guides/fly-secrets.md` and the reference pages.
- Fly itself is unobserved: everything rests on its published API document and a stand-in that answers as it says.
