## ADDED Requirements

### Requirement: A mirror declares many mappings at once

`flake.safix.mirrors.<name>` SHALL select entries by owner, by a group of people and by name globs, and SHALL expand into one mapping per selected entry and per declared store target, with the id `<name>.<user>.<entry>` and `{user}` and `{name}` substituted in the far side's strings.
An expanded mapping SHALL be typed and judged exactly as a hand-written one, so the hub across stores and every target rule govern it.

#### Scenario: A new entry is mirrored without a new mapping

- **WHEN** a mirror selects alice's entries matching `api-*` into pass at `{user}/{name}`, and alice is given a new entry `api-key`
- **THEN** the projection carries a pass mapping `<mirror>.alice.api-key` at `alice/api-key` with the target's default fields, and no mapping was written by hand

### Requirement: An expansion that maps one store item twice is refused at evaluation

Evaluation SHALL refuse a mirror whose expansion has an id a hand-written mapping already has, or whose expanded mappings break a target rule together with the hand-written ones, naming the mirror and the rule.
It SHALL refuse a mirror naming an undeclared user or group, one that covers nobody, and one that names no target.

#### Scenario: A mirror onto an address a hand-written mapping already names

- **WHEN** a hand-written pass mapping names `alice/api-token` and a mirror expands alice's `api-token` to the same path
- **THEN** evaluating the projection fails, naming the mirror and both mappings, and no mapping set is produced

#### Scenario: A mirror pulling onto a generated entry

- **WHEN** a mirror's leg is `two-way` and its glob selects an entry a generator produces
- **THEN** evaluating the projection fails, naming the expanded mapping as a second producer
