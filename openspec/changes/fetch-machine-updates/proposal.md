# Proposal

## Why

An operator cannot tell which machines received a change or reach a machine while it is offline.
Reinstalling every machine to find out also restarts services unnecessarily.

## What changes

- Report installed ciphertext, service actions and update attempts from standalone and module installations.
- Compare a selection of machines over SSH, skip current machines on request and restore the previous installation when a restart fails.
- Let a standalone machine fetch its own published signed bundle on a schedule, without giving the downloader installation privileges.

## Capabilities

### Modified capabilities

- `host-support`: report installations, compare and deploy a fleet, and fetch signed updates.

## Impact

The installer, consumption modules, host state, scheduler, bundle transport, SSH commands and operator reference change together.
Existing installations need no timer or new signing key.
