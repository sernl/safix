# Proposal

## Why

Adding one secret currently requires editing declarations, updating the policy and then writing a value.
A failed write can leave an unusable declaration.

## What changes

- Declare one secret and store or generate it with `safix add`, or declare it without a value.
- Ask for missing details on a terminal and show the next command after success.
- Resolve the proposed edit before accepting a value and undo it if publication fails.

## Capabilities

### Modified capabilities

- `onboarding`: add one stored or generated secret in a declaration file or a Nix module.

## Impact

The command, declaration editors, write and signing paths, tutorials and command reference change.
Existing declarations and stored secrets need no conversion.
The private recovery record now carries a version and identifies its checkout.
Older writers refuse the new record.
