# Proposal

## Why

clan's vars and agenix-rekey let a generator read a value another machine or person produced.
safix refused every dependency outside the person's own set, including a value another person had already granted them and a public output anyone can read, so a derived value that belonged to bob but was computed from alice's had no declaration.
Separately, a grantee of a generated entry counted the owner's generator among their own, so `safix generate <grantee>` could mint and commit the owner's value.

## What Changes

- A bare dependency name reads one of the person's own entries or an entry granted to them with `sharedWith`; the grant, not the dependency, decides that they may read it.
- `<owner>/<name>` reads another person's public output, staged at `$in/<owner>/<generator>/<name>` from the clear file.
- `<owner>/<name>` naming another person's secret is refused at evaluation with the `sharedWith` line that would put it in the person's audience, and naming an undeclared person is refused.
- A grantee never runs the owner's generator: their plan leaves it out and `safix generate <grantee> <entry>` is refused with `safix::no_generator`.
- A regenerating run lists each generator of another person that reads a replaced value, with the command that re-derives it, and does not run it; `check` dates the dependency off its owner's stamp record and reports the dependent as stale until it re-runs.

## Impact

- `modules/flake/safix/resolve.nix`, `types.nix`; `crates/safix-core/src/model.rs`, `inputs.rs`, `generate.rs`, `check.rs`, `picker/mod.rs`, `declaration_file/resolve.rs`.
- `docs/reference/declarations.md`, `docs/reference/cli/generating-and-rotating.md`, `docs/guides/generators.md`.
- `crates/safix/tests/derived_values.rs` (new), `crates/safix/tests/harness/mod.rs`, `modules/flake/checks/generators.nix`.
- Public interface: `Tree::add_dependency` takes the staging path; `Tree::add_public_dependency`, `Placements::{dependency, staged_under, dependents_elsewhere}`, `Dependency` and `UserPlan::cascade_all` are new; `Placements::producer_of` skips granted placements.
