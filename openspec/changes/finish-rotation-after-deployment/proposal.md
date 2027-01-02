# Proposal

## Why

A successful rotation can leave copies and clients using the old credential.
Retiring it before those clients catch up can stop the service.

## What changes

- Warn before rotation and external expiry deadlines.
- Notify an operator of scheduled failures and outstanding work, including on OpenRC.
- Let a named or due rotation converge copies and deploy to standalone machines.
- Allow automatic retirement only after every installation confirms and the waiting period passes.
- Push only when asked.

## Capabilities

### Modified capabilities

- `secret-rotation`: warn, notify, deploy and check retirement evidence.
- `host-support`: register and remove a daily user schedule on OpenRC.

## Impact

The changes affect both declaration formats, scheduled jobs, rotation reports and service retirement decisions.
Existing projects keep manual deployment and retirement unless they opt in.
