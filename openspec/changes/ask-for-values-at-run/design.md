# Design

## Context

safix delivers stored values, and every rule about recipients, custody and verified writes is about a stored one.
A value that is asked for and not stored must not weaken any of them, and must never be mistaken for a stored value that is missing.

## Decisions

### An unstored entry has no placement

It appears in the contract, with `stored: false`, and in no placement, audience, rule or plan.
Everything that walks placements therefore cannot meet it, and everything that looks an entry up by name is told what it is.
The alternative, a placement marked as empty, would have every verb that walks placements learn to skip it, and a missed one would report a missing value or write one.

### A table prompt is a generator of one persisted prompt

The table form projects as the generator a nix declaration of `prompts.<name>.persist` projects as, so `generate`, its verification, its commit and its record are the existing ones.
`prompt = true` projects no generator and is stored as `set --missing` stores a value, because that is the behaviour it stands for.

### The question goes to the terminal, not to standard input

The command keeps the operator's standard input, so a pipe into the command must not be read as an answer.
`--set-missing` keeps its own rule, that standard input is a terminal.

### The order of a run

Values to be stored are asked for first, because storing one may be refused and an unstored value typed before it would be lost.
The reason is settled next, so a run refused for want of one never asks for a value it would throw away.
Unstored values follow, then the access record, then the first decryption.
A run with something to ask for and no terminal is refused before any of it.

### An empty answer

A required entry answered with nothing is refused, and an optional one, or a group's member, is absent, as it would be with no stored value.
A member of an `exactly_one` group is asked for only while no other is present, since an answer beside a present member could only be refused.

### Contradictions are refused rather than resolved

`stored = false` beside anything that stores, mints, shares, rotates or defaults a value is refused by both resolvers with `safix::declaration_invalid`.
`prompt` on an optional or defaulted entry is refused, because a run does not need the value and would have to guess whether to ask.

## Risks

- A question is written to standard error, as every prompt of safix is; a run whose standard error is redirected asks without showing what for.
- A run learns from the declarations that it will ask, so without a flag a key typed before they are read is echoed by the terminal; it is discarded as an answer.
- The value is in the command's environment, as every delivered value is.
