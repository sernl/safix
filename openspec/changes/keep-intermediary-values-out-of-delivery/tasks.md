# Tasks

## 1. Declaration

- [x] 1.1 Declare `intermediary` in nix and `safix.toml`, carry it on the placement, and refuse a grant that reaches a machine.
  Verify the `safix-generators` flake check's `intermediaryPlaced`, `intermediaryToMachineMessages` and `intermediaryToMachineFires` expectations and the `generator-tags` declaration-file agreement fixture.

## 2. Delivery

- [x] 2.1 Leave intermediaries out of `run --all`, `env --all` and the provider's served set, and refuse one named with `--only`.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- an_intermediary_reaches_a_composed_value_and_no_delivery`.
- [x] 2.2 Leave intermediaries out of the install manifests a profile builds.
  Verify the `safix-generators` flake check's `intermediarySelected` expectation, which reads the selection an install manifest is built from for the owner and for a grantee.
  Recorded, not observed: no VM test installs a fleet holding one.

## 3. Documentation

- [x] 3.1 State the option, its delivery and its refusal in both declaration references, the refusal table and the generators guide.
