## ADDED Requirements

### Requirement: A persisted prompt is stored as the output of its name

A prompt declared with `persist = true` SHALL have its answer written, with nothing added and nothing removed, as the generator's output of the same name before the generator's script runs.
Evaluation SHALL refuse a persisted prompt whose name is no output of its generator, and a `hidden` or `multiline-hidden` one persisted into an output that is not secret.
A script generator whose every output is a persisted prompt SHALL be accepted without a script and SHALL run nothing in the sandbox.

#### Scenario: A prompted secret needs no script

- **WHEN** a generator declares only a persisted prompt named after its entry, and `safix generate` is answered `CANARY-persisted`
- **THEN** the entry's value is exactly `CANARY-persisted`

#### Scenario: A script derives from a persisted output

- **WHEN** a generator persists a prompt into its entry and its script reads `$out/<entry>` to write a further output
- **THEN** the further output is derived from the answer

#### Scenario: A persisted prompt naming nothing is refused

- **WHEN** a persisted prompt's name is neither the entry nor one of its files
- **THEN** evaluation refuses the generator, naming the prompt
