# Tasks

## 1. Generation at every scope

- [x] 1.1 Share `generateKey` and its script across scopes, publish `<keyFile>.pub`, and refuse `generateKey` without `keyFile`.
- [x] 1.2 Run it at system scope outside the enable gate, ordered before the users, activation and services installation steps.
  Verified by evaluating a NixOS configuration: `safixGenerateIdentity` exists and is among the dependencies of both installation steps.
- [x] 1.3 Document the bootstrap.
- [x] 1.4 Verify `openspec validate enrol-a-host-that-minted-its-identity --strict`.
- [x] 1.5 The minting of the identity on a booted host is recorded, not observed: no VM check boots a host that mints its own key; the script is the one the home scope ran in 0.6.1, which its tests hold.
