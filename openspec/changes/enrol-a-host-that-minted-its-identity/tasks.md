# Tasks

## 1. Generation at every scope

- [x] 1.1 Share `generateKey` and its script across scopes, publish `<keyFile>.pub`, and refuse `generateKey` without `keyFile`.
- [x] 1.2 Run it at system scope outside the enable gate, ordered before the users, activation and services installation steps.
  Verified by evaluating a NixOS configuration: `safixGenerateIdentity` exists and is among the dependencies of both installation steps.
- [x] 1.3 Document the bootstrap.
- [x] 1.4 Verify `openspec validate enrol-a-host-that-minted-its-identity --strict`.
- [x] 1.5 Hold the minting on a booted host and the bootstrap in `safix-installer-phases-vm`: the `fresh` node mints its key at first boot with nothing granted, publishes `<keyFile>.pub` mode 0444 equal to the key's recipient, and installs a value encrypted to that recipient after a switch to a configuration that grants it.
