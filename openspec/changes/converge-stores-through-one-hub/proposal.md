# Proposal

## Why

safix syncs declared entries with five stores, and each password-manager target carries its own copy of one converge loop: the selection, the read, the per-mode decision, the push, the pull, the memory and the report.
Adding a store therefore means a sixth copy, and the copies already differ in small ways nobody chose.

A declared entry mapped to several stores already has safix in the middle of them, and that is the only sanctioned way a value moves between two password managers.
But `safix sync` runs the targets one after another, each judging its own mappings alone, and that gives two wrong answers when one entry is mapped to more than one store:

- When two stores both changed since the last run, the target that runs first pulls its value into safix, and the second target then reports a conflict with safix's new value.
  The first store's change has won without anyone deciding it.
- When one store changed, a target that ran before the pull sees nothing to do, so the other stores only learn the new value on a second run.

And a mirror between two stores for fifty entries is fifty hand-written mappings per store.

## What Changes

- One converge engine for every store target other than clan: a target is an adapter answering a fixed set of questions (how its tool is invoked, how a value travels, how an item is addressed, where the two-way memory lives, what authentication state it requires, what refuses), and the selection, the decision, the write order and the report are the engine's.
  `keepassxc`, `pass`, `bitwarden` and `1password` are moved onto it; their declarations, refusals, outcome words and report wording do not change.
- One `safix sync` run judges every mapping of one safix entry together, across targets:
  - a store that changed since its last agreement is a mover, and so is a store a `<target>-to-safix` mapping names when it differs from safix;
  - with one mover, or several holding the same bytes, safix takes that value once and every other mapping of the entry converges to it in the same run;
  - with movers holding different values, nothing is written for that entry, and every mapping of it is reported as a conflict naming the mappings that moved;
  - a `<target>-to-safix` mapping whose store would be left behind by another mover, a pull that safix's write path refused, and a mapping of the entry that could not be read each withhold the entry's pull and are reported as such.
  A run narrowed to a target or to named mappings judges the mappings it selected as the whole group, and says so in the reference.
  Clan mappings keep their own pass, which runs first.
- `flake.safix.mirrors.<name>` declares a mirror between stores for a declared set of entries: the users it covers, or a declared group of them, and name patterns.
  Each mirror leg names a target, a mode, and an address template in which `{user}` and `{name}` are replaced; evaluation expands it into that target's own mappings, named `<mirror>.<user>.<name>`, so every refusal a hand-written mapping meets applies to each one.
- `safix audit` gains a table of every entry mapped to more than one store: one row per entry, one column per mapping, each cell saying whether that store agrees with safix, differs, holds nothing, or could not be read, in text and in `audit/1`.
- New refusal codes: `safix::sync_group_contested` (the conflict above, as a finding), `safix::sync_group_incomplete` and `safix::sync_group_pull_refused`.

## Impact

- `crates/safix-core/src/converge.rs` (new), `endpoint.rs`, `sync.rs`, `store.rs`, `pass.rs`, `bitwarden.rs`, `onepassword.rs`, `audit.rs`, `error/{mod,code,prose}.rs`.
- `crates/safix/src/main.rs`, `render.rs`, `json/{sync,audit}.rs`.
- `modules/flake/safix/{options,default,mirrors}.nix` (`mirrors.nix` new), `modules/flake/checks/`.
- `docs/guides/syncing-password-managers.md`, `docs/reference/cli/password-managers.md`, `docs/reference/declarations.md`, `docs/reference/refusals.md`, `docs/reference/json-output.md`, `docs/concepts/threat-model.md`.
- `crates/safix/tests/hub.rs` (new), stubs under `crates/safix/tests/support/`.
- safix-core public interface: `Endpoint` gains the memory, absence and refusal questions and its `write` takes the memory; `pass::Outcome`, `onepassword::Outcome` and the four targets' `run` functions are replaced by `sync::Outcome` and `sync::run_stores`.
