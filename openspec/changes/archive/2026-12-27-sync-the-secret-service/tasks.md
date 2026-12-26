# Tasks

## 1. The target

- [x] 1.1 Measure libsecret 0.21.7's `secret-tool` against gnome-keyring 50.0 on a private session bus: `store` reads standard input to its end and updates in place only an item whose attributes equal the given set; `lookup` says nothing for an absent item and for a locked one alike, and `search --all` tells them apart; on a bus where nothing provides the Secret Service every verb reports it, and exits 1 in the check; one earlier probe saw it not exit.
- [x] 1.2 Add the `secret-service` store target through the registration layer: `StoreTarget::SecretService`, `crates/safix-core/src/secret_service.rs`, `modules/flake/safix/secret-service.nix`, the reserved word in `bridge.rs` and `reserved.nix`, the `fields.nix` row, both report schemas.
- [x] 1.3 Bound the opening question at 10 seconds and refuse the run when no Secret Service answers.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against `crates/safix/tests/support/secret-tool-stub.rs`, which fails any invocation carrying a value in its argument vector and any `clear` or `lock`.
  Verify `cargo test -j 3 -p safix --locked --test secret_service`.
  Done: 11 passed, among them the deadline refusal driven through the stub's `no-service` switch.
- [x] 2.2 Drive push, pull, two-way, locked, ambiguous, wider-item and no-service runs against the real `secret-tool` and gnome-keyring on a bus the test starts, as `checks.safix-secret-service-cli`.
  Verify `cargo test -j 3 -p safix --locked --test secret_service_cli -- --test-threads 1` with libsecret, gnome-keyring and dbus on the path.
  Done: 6 passed against libsecret 0.21.7, gnome-keyring 50.0 and dbus 1.16.2.

## 3. Documentation

- [x] 3.1 Write `docs/guides/secret-service.md`, the refusal rows, the command reference section and the index link.
- [x] 3.2 Verify `openspec validate sync-the-secret-service --strict`.
