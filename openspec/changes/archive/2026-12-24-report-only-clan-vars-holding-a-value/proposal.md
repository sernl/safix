# Proposal

## Why

`clan vars list <machine>` prints a var that a generator declares but that holds no value as `<generator>/<file>: <not set>`, and prints a public var's value verbatim after its id, over several lines where the value has them.
`safix audit clan` read every line holding `: ` as a var, so it reported a declared var without a value as lingering, and a continuation line of a multi-line public value as a var of its own.

## What Changes

- The audit's clan enumeration leaves out a var clan reports as `<not set>`: nothing is stored under it, so there is nothing to account for.
- A line counts as a var only where its id half has the `<generator>/<file>` shape and holds no whitespace, so a public value's continuation lines are never read as vars.

## Capabilities

### Modified Capabilities

- `bridge-transfer`: the lingering report covers the vars clan reports holding a value.

## Impact

- `crates/safix-core/src/clan.rs`.
- `crates/safix/tests/audit.rs`, `crates/safix/tests/support/clan-stub.rs`.
