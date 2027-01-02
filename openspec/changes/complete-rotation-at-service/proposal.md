# Proposal

## Why

Rotating a single value with operator scripts leaves the first credential, key pairs and administrator access to manual steps.
The database recovery tests do not run automatically.

## What changes

- Exercise real database servers and failed Git writes in automatic checks.
- Rotate all parts together, with optional separate authority and first creation.
- Ship PostgreSQL, MariaDB and experimental GitHub deploy key operations.

## Capabilities

### Modified capabilities

- `secret-rotation`: extend safe preparation, promotion and retirement to these credentials.

## Impact

The declaration resolvers, schemas, signed rules, encrypted rotation record, sandbox and rotation guide change together.
Existing single-value records keep their format.
