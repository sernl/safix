## MODIFIED Requirements

### Requirement: Retired and reserved verbs are recorded rather than left mysterious

The command's help SHALL state which verbs from the tool this package replaces do not exist here, and why.
Where a word this package's own vocabulary once used is retired outright, the help SHALL say so; where one is reserved for a feature not yet built, the help SHALL say that instead, so a reservation is never mistaken for an oversight.
Where a verb exists but is invoked by a machine rather than by an operator, the help SHALL say that too.

#### Scenario: The recorded absences

- **WHEN** the help text is read
- **THEN** it states that no verb delivers a value to a machine on an ongoing basis, because activation already delivers what it would, and that `run` and `env` deliver to one process or one output the operator names, once per invocation
- **AND** it states that no export verb exists, naming clan's own `export` as the bulk plaintext dump safix's design refuses to build on either side of the boundary
- **AND** it states that `env` is not that verb: it writes no file of its own choosing, prints only the entries a selection names, and refuses a terminal by default

#### Scenario: A reserved absence is told apart from a retired one

- **WHEN** the help text's entry for `import` is read
- **THEN** it describes the verb that ingests values from a plaintext source one entry at a time, encrypted, never replacing a held value
- **AND** it states that `export` stays retired, naming `run` and `env` rather than a file as the inverse of `import`

#### Scenario: `upload` exists under a name clan also uses, with narrower semantics

- **WHEN** the help for `upload` is read
- **THEN** it states that it moves only a machine's own host identity, once, before that machine's first activation
- **AND** states that it is not clan's ongoing vars-delivery verb of the same name, because activation already delivers what this package resolves for a machine that already has its identity
- **AND** it names this package's own `install` verb as what performs that delivery, rather than naming the framework this package no longer depends on

#### Scenario: A machine-facing verb is marked as one

- **WHEN** the help enumerates the verbs
- **THEN** `install` is described as the verb an activation runs rather than one an operator types
- **AND** it is the only verb so described, so the mark means something

## ADDED Requirements

### Requirement: set fills every missing value in one sitting

`safix set --missing [<user>]` SHALL prompt, on a terminal, for each entry the person holds in the selected profile that is required, holds no value and has no generator, in entry-name order, printing the file and key before each prompt and committing each value as `set` does.
An empty first answer SHALL skip that entry; `check` SHALL remain read-only.

#### Scenario: Each missing value is asked for once

- **WHEN** a person holds four entries, one with a value, one with a generator and two required and empty
- **THEN** `safix set --missing` prompts twice, for the two empty required entries, and makes two commits

#### Scenario: Skipping leaves the entry valueless

- **WHEN** the operator answers the first prompt for an entry with nothing
- **THEN** that entry is left without a value, the run moves to the next one, and the closing line names it as skipped

#### Scenario: No terminal, no prompts

- **WHEN** `safix set --missing` runs with standard input that is not a terminal
- **THEN** it refuses before prompting, naming `safix import` as the way to fill several values from a stream

#### Scenario: check still asks for nothing

- **WHEN** `safix check` runs with required entries empty
- **THEN** it reports them as findings naming `safix set --missing` among the remedies, and prompts for nothing
