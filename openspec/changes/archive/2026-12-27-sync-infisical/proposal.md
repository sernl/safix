# Proposal

## Why

Teams that keep runtime secrets in Infisical, hosted or their own, copy values between it and safix by hand, and the copies drift.
The client's documented argument form puts a value in the argument vector, which safix does not allow; its `--file` reads whatever file it is given, and a link to standard input gives it a private one.

## What Changes

- A store target `infisical`, declared under `flake.safix.infisical` with an instance address, a project, an environment, a folder, a listing prefix and mappings naming one shared secret, in the four modes the other store targets take.
- The instance, project, environment and folder are passed on every invocation, so a repository's `.infisical.yaml` or `.infisical.json` decides none of them.
- A value reaches the client only on standard input, through `secrets set --file` naming a link to `/dev/stdin`, as one escaped YAML string.
  White space the server would trim is refused before anything is sent.
- A run needs a machine identity's token in the environment and is refused before the client is started without one, because the client would start a login by itself, and with a session would answer from a local backup when the instance is unreachable.
  A service token is refused, because a read with one ignores the declared project.
- Values are read as stored text: references unexpanded, personal overrides and imports left out.
- The client offers no condition on a write.
  safix reads the secret again immediately before writing, refuses one that moved, and reads the value back after; the guide says the race is narrowed and not closed.
- No mode deletes a secret, and the guide says the replaced values stay in Infisical's version history.

## Impact

- `crates/safix-core/src/secret_store/{infisical,unconditional,mod}.rs`, `target_report.rs`, `bridge.rs`.
- `modules/flake/safix/config-stores.nix`, `store-targets.nix`, `reserved.nix`; `modules/flake/checks/integration.nix`; `modules/flake/rust.nix`.
- `crates/safix/tests/infisical.rs`, `support/infisical-stub.rs`, `harness/mod.rs`.
- `docs/guides/doppler-and-infisical.md` and the CLI, refusal, environment and threat-model pages.
- Infisical itself is unobserved: the client was run by hand against a local stand-in for the API, and the checks use a stub.
