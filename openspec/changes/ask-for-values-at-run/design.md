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

1. The selection is refused for what nothing could supply.
2. It is refused for want of a terminal, where a question is certain.
3. The reason is settled, so a run refused for want of one has asked nobody and stored nothing.
4. The mapped stores of entries declaring `fallback` are asked, and the selection is judged again; a question that only their answer made necessary is refused here for want of a terminal.
5. Values to be stored are asked for and committed, because storing one may be refused and an unstored value typed before it would be lost.
6. Unstored values are asked for.
7. The access is recorded, naming both what a store answered and what the operator was asked for.
8. Stored values are decrypted and the command is started.

A store comes before a person because a value the team already keeps should not be typed again.
A store that cannot answer ends the run: a question in its place would have the operator type over a sign-in that lapsed.
`read-missing-values-from-mapped-stores` states the same order for the stores.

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
