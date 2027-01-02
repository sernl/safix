# Proposal

## Why

Deleting one grant can leave other routes to the same value.
Rewrapping alone does not invalidate a copy somebody kept.

## What changes

- Review and remove one person, transferring or explicitly discarding their entries.
- Record affected values on removal, membership loss and recipient repair.
- Report outstanding replacements and offer bulk rotation or a reasoned exception.

## Capabilities

### Modified capabilities

- `safix-cli`: remove a person from the declarations and rewrap affected files.
- `secret-rotation`: track and settle exposure after readers leave.

## Impact

The command edits both declaration formats, ciphertext, signed records and policy.
The declaration repository keeps a versioned record of exposures without secret material.
