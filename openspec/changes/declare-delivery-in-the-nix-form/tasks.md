# Tasks

## 1. The nix form

- [x] 1.1 Declare `flake.safix.delivery.entries` and `flake.safix.delivery.scopes`, read them through the declaration file's readers and `judge`, and project them into `flake.safix.lib.contract` with a null project and holders from the placements.
- [x] 1.2 Refuse a stored entry no user holds, an entry named `defaults`, and any delivery declaration beside `flake.safix.declarationFile`.
- [x] 1.3 Remove `redact` from nix placements (`flake.safix.users.<u>.private.<name>`, `flake.safix.catalogue.<name>`) and from `Placement`.

## 2. Checks

- [x] 2.1 Hold the `delivery` fixture's two forms to one contract, the undeclared nix form to the empty contract, and each mirrored refusal to a failed evaluation.
  Verify `nix build .#checks.x86_64-linux.safix-delivery-contract-agreement`.
  Done: passed. Drill: `moduleContract` reading `asPath` as null turned it red on `db-password`.
- [x] 2.2 Hold the Rust resolver to the nix translator on the `delivery` fixture.
  Verify `nix build .#checks.x86_64-linux.safix-declaration-file-agreement`.
  Done: passed, with the `delivery` fixture among the accepted ones; the integration suite it builds ran 1581 tests in 77 targets with none failed.
- [x] 2.3 A contract of the nix form's shape reaches `run`: the declared variable, `redact` either way, a scope declared `redact`.
  Verify `cargo test -p safix --locked --test process_delivery`.
  Done: 34 passed, including `a_flakes_delivery_declarations_reach_run`.

## 3. Documentation

- [x] 3.1 Document the options in the declarations reference, the contract under a flake in the JSON output reference, and the nix spelling in the process-delivery guide.
- [x] 3.2 Verify `openspec validate declare-delivery-in-the-nix-form --strict`.
