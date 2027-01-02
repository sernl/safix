# Proposal

## Why

The imitation cannot establish how a real service treats an edit, and 1Password warns that JSON updates can remove a passkey.

## What changes

- Run the shared cases offline and provide an owner-approved service workflow.
- Check revisions and read back writes without copying client errors into reports.
- Require per-mapping consent to edit an unmarked 1Password Login.

## Capabilities

### Modified capabilities

- `bitwarden-sync`: check stale edits and separate cloud and alternative-server evidence.
- `onepassword-sync`: protect existing Logins and separate offline and service checks.

## Impact

The two clients, both declaration paths, shared tests, workflow and guides change.
Both targets remain experimental.
