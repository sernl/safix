# Proposal

## Why

With `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` set, `op` talks to a 1Password Connect server instead of 1Password itself.
1Password documents `op run`, `op inject`, `op read` and `op item get --format json` as the commands that work there, and none that creates or edits an item.
`safix sync 1password` ran `op whoami` first and then wrote with `op item create` and `op item edit`, so there it could only fail partway, in `op`'s words, after reading both sides.

## What Changes

- With both variables set and non-empty, `safix sync 1password` refuses the first chosen mapping whose mode writes 1Password (`safix-to-1password`, `two-way`, `backup`) with `safix::manager_mode_refused`, before `op` is run.
- `1password-to-safix` mappings are served there, and `safix audit 1password` compares every mode, both through `op item get` alone: `op whoami` is skipped and no undeclared items are listed.
- safix neither reads nor stores either variable's value; `op` inherits both.
- One of the variables alone changes nothing.

## Impact

- `crates/safix-core/src/onepassword.rs`, `sync.rs`.
- `crates/safix/tests/onepassword_path.rs`, `support/op-stub.rs`.
- `docs/reference/environment.md`, `docs/reference/refusals.md`, `docs/guides/syncing-password-managers.md`.
- No Connect server was observed; the behaviour was tested against the stand-in for `op`, which answers `item get` alone when both variables are set.
