# Proposal

## Why

Rotating an entry changes the encrypted value but not the password or token the service accepts.
Changing the service by hand risks losing the only working value if the write or the following commit fails.

## What changes

- Let a generator declare how to change and verify an existing credential at the service, and optionally how to retire the previous credential after deployment.
- Save an encrypted candidate before replacing the working credential and resume interrupted work from the same checkout.
- Keep delivery on the current entry, warn when old clients will lose access and leave retirement to an explicit command.
- Let holders recover a pending or previous value through the same access controls and log as `get`.
- Allow approved corrections, cancellation of an unaccepted change and reader changes during deployment.

## Capabilities

### Modified capabilities

- `secret-rotation`: declare service scripts, prepare, verify, promote, recover and retire a credential.
- `encrypted-merge`: keep an open rotation together with its entry and refuse conflicting histories.

## Impact

Both declaration resolvers and schemas, generator definitions, the sandbox, signed documents and rules, recipient checks, storage writes, Git and vault commits, merge, the CLI and the rotation guide change together.
Projects without a service declaration keep their current projections, commands and storage.
No service client library becomes a safix dependency.
