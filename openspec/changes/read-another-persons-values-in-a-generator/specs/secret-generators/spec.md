## MODIFIED Requirements

### Requirement: A dependency chains generation and enrols its generator in rotation

Declaring a dependency SHALL make the depending generator re-run whenever the depended-upon value is regenerated, transitively, in dependency order, where the depending generator is the same person's.
The set to be re-run SHALL be shown and confirmed before anything runs.
A depended-upon value written outside a cascade SHALL leave the depending generator reported by `check` until it re-runs.

#### Scenario: Regenerating cascades downstream

- **WHEN** a value with dependents is regenerated
- **THEN** every generator downstream of it re-runs, transitively, in dependency order
- **AND** the cascade is not optional, because a value derived from a retired input is indistinguishable afterwards from one derived from the current input

#### Scenario: The cascade is confirmed once

- **WHEN** a cascade is about to run
- **THEN** the full set is listed and one confirmation is requested
- **AND** a documented flag answers that confirmation in advance

#### Scenario: A dependency written outside a cascade is reported

- **WHEN** a depended-upon value is written by `set`, `edit` or `sync`, none of which run generators
- **THEN** `check` reports every generator declaring that dependency as derived from a value that has changed since it ran
- **AND** the remedy regenerates the depending entry, whose own cascade re-runs everything derived from it in turn

#### Scenario: A dependency on another person's secret is refused

- **WHEN** a generator declares `<owner>/<name>` naming a secret of another person
- **THEN** evaluation fails naming the generator and the dependency
- **AND** the message gives the `sharedWith` declaration that would put the secret in the person's audience, after which the bare name reads it

#### Scenario: A granted entry is read by its bare name

- **WHEN** alice grants bob her generated `db` and bob's generator declares the dependency `db`
- **THEN** bob's generator reads the value at `$in/<generator>/db`
- **AND** bob's plan does not include alice's generator, and `safix generate bob db` is refused with `safix::no_generator`

#### Scenario: Another person's public output is read by owner and name

- **WHEN** bob's generator declares `alice/key-pub` and `key-pub` is a public output of alice's
- **THEN** the value is staged at `$in/alice/<generator>/key-pub`, read from the clear file

#### Scenario: Another person's dependents are named and not run

- **WHEN** alice regenerates a value a generator of bob's reads
- **THEN** the run ends by naming `safix generate --regenerate bob <entry>` and does not run it
- **AND** `check` reports bob's entry as derived from a value written since, dated off alice's stamp record

#### Scenario: A dependency naming a secret the user does not hold is refused

- **WHEN** a generator names a dependency that is not in the same user's resolved set, not granted to them, and not another declared person's public output
- **THEN** evaluation fails naming the generator and the missing name

## ADDED Requirements

### Requirement: A dependency never widens who can read a value

A dependency SHALL name one of the person's own entries, an entry granted to the person, or, as `<owner>/<name>`, another person's public output, and SHALL NOT itself widen who can read a value.

#### Scenario: A grantee never runs the owner's generator

- **WHEN** alice grants bob an entry her generator mints and `safix generate bob` runs
- **THEN** alice's generator does not run and alice's value is unchanged

### Requirement: A command names the person whose generator mints a granted value

Every command safix prints for minting or rotating a value a person was granted SHALL name the owner whose generator mints it, and no refusal or report SHALL suggest that the grantee replace it with `safix set`.
A `safix set` by the grantee SHALL remain a write of the one value both hold, dated in the stamp record they share.

#### Scenario: A grantee asks for the owner's generator

- **WHEN** bob runs `safix generate` or `safix rotate` for an entry alice generates and granted him
- **THEN** the refusal is `safix::no_generator`, says alice generates it, and gives `safix generate alice <entry>` and its `--regenerate` form

#### Scenario: A granted value is overdue

- **WHEN** `safix check` or `safix rotate --due` finds the value past its deadline
- **THEN** it is reported and rotated as alice's, whichever of the two names sorts first
- **AND** `safix rotate --due bob` lists it with alice's command and mints nothing
