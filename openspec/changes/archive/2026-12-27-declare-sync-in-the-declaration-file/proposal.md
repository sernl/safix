## Why

A project without nix can declare its users and secrets in `safix.toml`, but not the stores it keeps them in, so `safix sync` and `safix audit` had nothing to converge there.
The tables were left out of the first version of the declaration file as a matter of scope (the toml-declarations design's D4 and D15), not because of a rule; the vault and the clan bridge stay out for reasons that still hold.

## What changes

- `safix.toml` accepts `[keepassxc]`, `[pass]`, `[bitwarden]`, `[onepassword]` with their mappings, and `[mirrors]`, with the fields of `flake.safix.<target>` in snake case.
- Every target the registration of store targets names gets a table under its word, its mappings' far side under the same word, and a mirror leg, from that one registration on each side; a target registered without its declaration-file half does not compile.
- Both resolvers project them into the same records, with mirrors expanded, and the agreement check holds them equal.
- A mapping or expansion a target's rules refuse is refused at resolution with `safix::declaration_invalid` by both resolvers, because no flake check reads a declaration file under the built-in resolver; with a declaration file in a flake, the nix resolver refuses a nix-declared mapping those rules report as well.
- `[bridge]` stays refused, now with its own reason: the clan bridge reads a clan flake, which only a nix evaluation can open.
- A mirror in the declaration file has no `group`, because groups are declared in nix.

## Capabilities

### Modified capabilities

- `toml-declarations`: the declaration file declares store targets, their mappings and mirrors.

## Impact

- `crates/safix-core/src/declaration_file/{parse,merge,stores,mod,resolve}.rs`, `modules/flake/safix/{declaration-file,default}.nix`, `schema/declaration-file.schema.json`, the agreement fixtures, and the declaration-file reference.
- Breaking for a flake that sets `flake.safix.declarationFile` and also declares a mapping a target rule reports: evaluation now throws where only the flake check failed before.
