# Proposal

## Why

Changing an entry can replace every ciphertext in its document.
Git cannot tell two independent edits from competing edits, and a clean text merge can invalidate the document authentication code.

## What changes

- Resolve encrypted conflicts from the Git index with `safix merge`, leaving the operator to inspect and continue.
- Offer an optional local driver for documents it can safely merge without evaluating declarations.
- Reconcile records and generated policy, and identify unmerged files on reads.

## Capabilities

### New capabilities

- `encrypted-merge`: merge entries and their records without exposing values or restoring access.

### Modified capabilities

- `safix-cli`: report unresolved index entries before trying to read ciphertext.

## Impact

The Rust library handles Git stages, document comparison, recipient policy and verified replacement.
The command handles choices, setup, completion and operation-specific guidance.
The guide and reference cover recovery and the limits of checks without decryption.
