# Proposal

## Why

Teams that hand settings and secrets to their programs through Doppler copy values between it and safix by hand, and the copies drift.
Doppler's client takes a value on standard input and returns the stored text, so safix can converge a mapping through the shared engine without holding a Doppler token.

## What Changes

- A store target `doppler`, declared under `flake.safix.doppler` with a project, a config, a listing prefix and mappings naming one secret, in the four modes the other store targets take.
- The project and config are passed on every invocation, and a token that answers about another project or config is refused before any mapping is read.
- A value reaches `doppler secrets set <NAME>` only on standard input.
  A carriage return at the end of a line and a line longer than 65535 bytes, which the client's line reading would change or fail on, are refused before anything is sent.
- Values are read, compared and written as stored text, with `${OTHER}` references unexpanded; a secret with restricted visibility is refused.
- The client offers no condition on a write.
  safix reads the secret again immediately before writing, refuses one that moved, and reads the value back after; the guide says the race is narrowed and not closed.
- A new refusal, `safix::secret_store_write_unverified`, reports a write that did not read back as sent.
- No mode deletes a secret, and the guide says the replaced values stay in Doppler's version history.

## Impact

- `crates/safix-core/src/secret_store/{doppler,unconditional,mod}.rs`, `error/`, `target_report.rs`, `bridge.rs`.
- `modules/flake/safix/config-stores.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/integration.nix`; `modules/flake/rust.nix`.
- `crates/safix/tests/doppler.rs`, `support/doppler-stub.rs`, `harness/mod.rs`.
- `docs/guides/doppler-and-infisical.md` and the CLI, refusal, environment and threat-model pages.
- Doppler itself is unobserved: the client was run by hand against a local stand-in for the API, and the checks use a stub.
