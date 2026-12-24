# Tasks

## 1. The engine

- [x] 1.1 Extend `Endpoint` with the memory, absence, refusal and listing questions, and write `converge.rs`'s three phases.
- [x] 1.2 Move keepassxc, pass, bitwarden and 1password onto the engine, keeping their declarations, refusals and report wording.
- [x] 1.3 Run the four targets' integration suites unchanged.

## 2. The hub

- [x] 2.1 Group a run's mappings by safix entry and reconcile movers, contests, withheld pulls and pushes of the converged value.
- [x] 2.2 Test one mover, two different movers, two equal movers, an unread mapping and a pulling mapping left behind, across KeePassXC, Bitwarden and 1Password.

## 3. The audit table

- [x] 3.1 Add the multiply-mapped entry table to `audit` and `audit/1`.

## 4. Documentation and checks

- [x] 4.1 Document the engine's rules, the hub and the table in the guide, the reference, the refusals and the threat model.
- [x] 4.2 `openspec validate converge-stores-through-one-hub --strict`.
