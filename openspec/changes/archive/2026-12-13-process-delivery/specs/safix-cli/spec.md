## ADDED Requirements

### Requirement: `run` and `env` join the closed subcommand set

The command SHALL accept `run` and `env` as subcommands, listed in its help with their forms and one line each, placed after `view` among the reading verbs.
Neither verb SHALL be described as machine-facing.

#### Scenario: The verbs are discoverable

- **WHEN** the help enumerates the verbs
- **THEN** `run` and `env` appear with their forms and one-line meanings
- **AND** the unknown-subcommand refusal names both

#### Scenario: Each verb's help states its exposure

- **WHEN** `safix run -h` or `safix env -h` is read
- **THEN** it states what plaintext the verb exposes and to whom, as the process-delivery capability requires

### Requirement: `run` and `env` evaluate as every other reading verb does

`run` and `env` SHALL read placements and the contract through the same evaluation seam every other verb uses, and SHALL behave identically under `--entry` or `SAFIX_ENTRY` as against an equivalent flake.

#### Scenario: The same delivery under either evaluation path

- **WHEN** `safix env --all --format json` runs once against a flake and once under `--entry` naming an equivalent entry file
- **THEN** the two outputs are byte-identical

## MODIFIED Requirements

### Requirement: Values move through pipes wherever a pipe remains possible

Secret and private-key payloads SHALL cross cryptographic subprocess boundaries through pipes, never command arguments or environment variables. Plaintext files SHALL be confined to protected generator/editor staging, `run`'s delivery staging, private runtime installation state and explicitly selected owner-protected identity custody locations outside repositories and the Nix store.

#### Scenario: The stream-writing and reading verbs are unchanged

- **WHEN** a value is written from standard input or read to standard output
- **THEN** it travels a pipe end to end

#### Scenario: The encrypting backend is still driven by pipes

- **WHEN** the encrypting backend is invoked for any operation
- **THEN** the value reaches it on a pipe
- **AND** no invocation names a value in its arguments or environment

#### Scenario: The exception is bounded and named

- **WHEN** the exception to this requirement is read
- **THEN** it names generator and editor staging, `run`'s delivery staging, runtime installation and protected local identity custody
- **AND** migration staging and published recovery artifacts contain ciphertext, not plaintext

#### Scenario: The change from the earlier absolute is stated

- **WHEN** this requirement is compared against the one it replaces
- **THEN** the difference is stated rather than presented as a clarification
- **AND** the reason is recorded: generators and editors need seekable files, installed services consume runtime paths, and cryptographic tools retain identities in protected local custody

#### Scenario: The delivery child is the only environment exception

- **WHEN** every child process the command starts is enumerated
- **THEN** only the child `run` starts for the operator's command carries a plaintext value in its environment
- **AND** the reason is recorded: a program that reads its configuration from its environment can be given a value no other way, and the operator named that program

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

- **WHEN** the help for `import` is read
- **THEN** it states that `import` is reserved for a future, unbuilt feature — ingesting a value from an external plaintext source one entry at a time — rather than retired outright
- **AND** it states that this is distinct from `export`'s retirement, which is permanent

#### Scenario: `upload` exists under a name clan also uses, with narrower semantics

- **WHEN** the help for `upload` is read
- **THEN** it states that it moves only a machine's own host identity, once, before that machine's first activation
- **AND** states that it is not clan's ongoing vars-delivery verb of the same name, because activation already delivers what this package resolves for a machine that already has its identity
- **AND** it names this package's own `install` verb as what performs that delivery, rather than naming the framework this package no longer depends on

#### Scenario: A machine-facing verb is marked as one

- **WHEN** the help enumerates the verbs
- **THEN** `install` is described as the verb an activation runs rather than one an operator types
- **AND** it is the only verb so described, so the mark means something
