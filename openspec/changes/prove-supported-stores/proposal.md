# Proposal

## Why

A working client invocation alone does not show whether a store keeps the bytes safix sent, or what happens when another writer wins.
Operators also need to see the direction of a change before applying it.

## What changes

- Run the same cases against each supported tool and publish the observations by platform.
- Refuse lossy writes and detected races, and distinguish these checks from an atomic version condition.
- Preview store decisions without changing values or agreements.
- Let rotation publish and check its selected copies without pulling.

## Capabilities

### Modified capabilities

- `store-hub`: shared real-store contract, preview and publication after rotation.
- `pass-sync`: refuse a record that would read back with different bytes or fields.
- `secret-service-sync`: per-call deadlines, refusal of oversized writes, and the distinction between address attributes and database metadata.

## Impact

The convergence engine, supported adapters, sync command, integration checks and reference change together.
EJSON remains read-only.
No stored format changes.
