# Proposal

## Why

agenix-rekey's `tags` let an operator regenerate a group of related secrets, such as everything a TLS front end reads, in one run.
safix could run one generator or all of them.

## What Changes

- A generator carries `tags`, a list of names (`[a-z0-9][a-z0-9_-]*`), in nix and as `generate.tags` in `safix.toml`; a tag that is not a name is refused at evaluation by both resolvers.
- `safix generate --tag <tag>` runs the person's generators carrying the tag, in dependency order; the flag is repeatable and selects those carrying any of the tags.
- With `--regenerate`, the set is the tagged generators and everything derived from them, confirmed once.
- A tag none of the person's generators carries is refused with `safix::unknown_tag`, listing the tags that are carried; a tag with an entry name is a usage error.
- Tags are outside the definition digest.

## Impact

- `modules/flake/safix/types.nix`, `resolve.nix`, `declaration-file.nix`, the editor schema; `crates/safix-core/src/generate.rs`, `model.rs`, `definition.rs`, `declaration_file/*`, `error/*`.
- `crates/safix/src/main.rs`, `grammar.rs`, `usage.rs`, the completion tables.
- `docs/reference/declarations.md`, `docs/reference/declaration-file.md`, `docs/reference/cli/generating-and-rotating.md`, `docs/reference/refusals.md`, `docs/guides/generators.md`.
- Public interface: `generate::run` takes a `Select`; `Generator` gains `tags`; `Error::UnknownTag` is new.
