## Why

Repeating a deploy command for each server makes it easy to miss a machine or repeat a broken installation across a fleet.

## What changes

Declare an optional SSH destination per machine and review all requested installations before contacting the first server.
Send to one machine first, then to a bounded number in parallel, and report each result.

## Capabilities

### Modified capabilities

- `host-support`: select, preview and deploy several standalone installations together.

## Impact

The command, both declaration resolvers, the signed declaration record, the JSON reports and host tests change.
The bundle and receiver formats do not change.
