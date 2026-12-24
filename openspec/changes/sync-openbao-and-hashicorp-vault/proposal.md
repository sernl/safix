# Proposal

## Why

Teams that keep runtime secrets in OpenBao or HashiCorp Vault copy values between those servers and safix by hand, and the copies drift.
safix already converges mappings into password managers through one engine; a secret server is another store with its own client, check-and-set and version history.
sops' own Vault key service stays off: this change copies values into a server's KV engine and never encrypts a safix file with a server's key.

## What Changes

- Two store targets, `openbao` and `hashicorp-vault`, declared under `flake.safix.openbao` and `flake.safix.hashicorpVault` with an address, a namespace, a KV version 2 mount, a listing prefix and mappings naming a path and a key, in the four modes the other store targets take.
- `safix sync` and `safix audit` converge them through the shared engine.
  A value reaches the client only on standard input, through `kv put` or `kv patch` with `<key>=-`; every write carries `-cas` with the version this run read; a change patches the mapped key and keeps the others.
- The client is checked to be authenticated and the server unsealed before any mapping is read; safix runs neither a login nor an unseal.
- An address that splits into a path and a key two ways, a KV version 1 mount and a value that is not UTF-8 are refused.
- No mode deletes, destroys or rolls back a version, and the guide says the versions a write supersedes stay readable.
- Refusals `safix::secret_store_sealed` and `safix::secret_store_value_altered` are added beside the other secret-store refusals.

## Impact

- `crates/safix-core/src/secret_store/{mod,vault,process,json}.rs`, `error/`, `target_report.rs`, `bridge.rs`, `secret.rs`.
- `modules/flake/safix/secret-stores.nix`, `store-targets.nix`, `reserved.nix`, `fields.nix`; `modules/flake/checks/secret-stores.nix`, `integration.nix`; `modules/flake/rust.nix`.
- `crates/safix/tests/openbao.rs`, `openbao_cli.rs`, `support/bao-stub.rs`, `harness/mod.rs`.
- `docs/guides/secret-servers.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`, `docs/concepts/threat-model.md`.
- HashiCorp Vault is unobserved: `vault` is unfree, and the flake admits no unfree package.
