## Why

Keeping a set of entries in several stores means writing one mapping per entry and per store by hand, and a new entry is left out until someone remembers to add its mapping.
agenix-rekey and clan have no equivalent, and the hub across stores already makes several mappings of one entry safe to declare; what is missing is a way to declare them at once.

## What changes

- `flake.safix.mirrors.<name>` selects entries by owner (`users`), by a nix group of people (`group`), by name globs (`names`) and by delivery scopes (`scopes`), and declares one leg per store target with its `mode` and its far side, whose strings take `{user}` and `{name}`.
- A mirror expands into ordinary mappings with ids `<mirror>.<user>.<name>` when the projection is evaluated, typed through each target's own mapping type, so every rule of the hub and of the target governs them.
- Evaluation refuses a mirror naming an undeclared user, group or scope, one covering nobody, one naming no target, an expansion whose id a hand-written mapping already has, and an expansion a target's rules refuse together with the hand-written mappings, such as two mappings at one address or a pull onto a generated entry.
- `checks.safix-mirrors` holds the expansion and each refusal.

## Capabilities

### Modified capabilities

- `store-hub`: a mirror is declared once and expands into the mappings the hub converges.

## Impact

- New option `flake.safix.mirrors`; `modules/flake/safix/mirrors.nix`; `resolve.nix` exports `expandGroups`.
- Selection does not read generator tags: a mirror selects entries, which have no tags, and a tag selector would cover generated entries alone.
- Selection by scope reads the contract, so it covers `flake.safix.delivery.scopes` and a declaration file's `[scopes]` alike. It narrows the owners' entries and never adds an owner: an entry a scope lists that no covered user holds a stored placement of, such as another user's or a composed one, gets no mapping.
