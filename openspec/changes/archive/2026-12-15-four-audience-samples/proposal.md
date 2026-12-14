# Proposal

## Why

The README walked one plain NixOS flake end to end and left the other ways of using safix to pages a first-time reader had to find.
A reader using the dendritic pattern, home-manager on another Linux, or no Nix at all had no sample to copy, and the command sequences the documents showed were not run by any check.

## What Changes

- `README.md` gives the shortest path for each way of using safix: NixOS, NixOS with the dendritic pattern, home-manager, and a machine without Nix, each linking its sample and its guide, with nix-darwin linked to its own guide.
- Four samples under `examples/`: `nixos`, `nixos-dendritic`, `home-manager` and `without-nix`. A check evaluates each NixOS host and home profile down to its build derivation, and another runs the no-Nix command sequence against the built command.
- The snippet check holds titled `console`, `toml` and `sh` blocks as well as nix blocks, comparing a console block's commands with a region of a tested script, and reads the whole `examples/` tree.
- `examples/quickstart` becomes `examples/services`, quoted by the templates and services guide.

## Capabilities

### Modified Capabilities

- `documentation`: the README walks one sample per audience instead of one example, and its snippets may come from any checked sample under `examples/`, including tested command sequences.

## Impact

- `README.md`, `docs/index.md`, `docs/tutorials/first-secret-without-nix.md`, `docs/guides/flake-parts.md`, `docs/guides/templates-and-services.md`, `examples/`.
- `modules/flake/checks/`: `examples-audiences`, `docs-snippets`, `mk-snippets-check`, `readme-snippets`, `examples-services`.
- `flake.nix`: the check-only `import-tree` input.
