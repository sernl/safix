# Proposal

## Why

Operators who keep shared credentials in LastPass have to copy values between it and safix by hand, and the copies drift.
The other password-manager targets converge declared mappings through one engine; LastPass has a command-line client, `lpass`, that can carry a value privately in both directions.

## What Changes

- A `lastpass` sync target: `flake.safix.lastpass.mappings.<name>` names a safix entry and a site account by its full name, `<folder>/<name>`, with one of the modes `safix-to-lastpass`, `lastpass-to-safix`, `two-way` or `backup`.
- `safix sync lastpass` and `safix audit lastpass` converge and compare those mappings through the shared engine.
- Before any side is read, `lpass sync` must find the key without asking and `lpass ls --sync=now` must refresh the local copy; otherwise the run is refused with `safix::manager_signed_out` or `safix::manager_refresh_failed`, naming `lpass login`.
  `lpass status` is not the check, because it asks only the agent and reports a `--plaintext-key` login as signed out.
- Each written account is changed in the local copy with `edit --sync=no` and sent with `lpass sync`, which waits for the upload queue.
  safix never logs in.
- The value, the username, the url and the notes each cross on the standard input of their own `lpass edit --non-interactive` call; every call sets `LPASS_ASKPASS=false`.
  A value or field holding a NUL byte is refused with `safix::manager_change_refused`, because `lpass` keeps only the bytes before it.
- An address that matches several accounts, or one account under another full name, is refused with `safix::manager_item_ambiguous`, detected by safix because `lpass show` exits zero when several match.
- A two-way mapping records its last agreement, a salted, slow hash of the agreed value (the `salt-the-agreement-record` change), as the password of the account `<name>.safix-sync-state` beside the mapped account, because `lpass` refuses custom fields on site accounts and prints no modification time that survives a local change.
  The guide says whom that hash helps: someone who can read the companion and not the account, which `lpass share limit` can produce.
- No mode deletes, moves or renames an account.
- `lastpass` is reserved as a mapping name and accepted as a target word by both report schemas.

## Impact

- `crates/safix-core/src/lastpass.rs`, `target_report.rs`, `bridge.rs`.
- `crates/safix/src/usage.rs`, `grammar.rs`.
- `modules/flake/safix/lastpass.nix`, `store-targets.nix`, `reserved.nix`, `modules/flake/checks/lastpass.nix`, `pass.nix`, `reserved-words.nix`, `integration.nix`, `modules/flake/rust.nix`, `flake.nix`.
- `schema/audit.schema.json`, `schema/sync.schema.json`.
- `crates/safix/tests/lastpass_cli.rs`, `lastpass_mock.rs`, `support/lpass-stub.rs`, `harness/mod.rs`.
- `docs/guides/lastpass.md`, `docs/reference/cli/password-managers.md`, `docs/reference/refusals.md`, `docs/reference/environment.md`.
- Behaviour against the LastPass service itself was not observed; the client was driven against the mock server its own test suite links.
