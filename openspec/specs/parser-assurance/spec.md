# parser-assurance Specification

## Purpose

Which hand-written readers of untrusted bytes carry generated-input coverage, what oracle each must answer to, what runs on every check and what runs on demand, how a fuzzing finding becomes a committed input, and the canary rule for readers that handle values.

## Requirements

### Requirement: Every hand-written reader of untrusted bytes has an inventory row

The repository SHALL keep one inventory of the readers it wrote itself that read bytes someone other than the operator can influence, each row naming the reader, its input source, its oracle and where it runs.
A reader left out SHALL be listed with the reason.

#### Scenario: A new reader arrives with its row

- **WHEN** a change adds a hand-written reader of a file, stream, record or protocol message that another person, program or host can write
- **THEN** the same change adds its inventory row, its oracle and its seed inputs
- **AND** a review that finds such a reader without a row treats it as incomplete

#### Scenario: A reader built only from a closed typed decoder is excluded with its reason

- **WHEN** a reader consists of a schema-derived decode into a closed type that refuses unknown fields, with no hand-written branch over the bytes
- **THEN** it is listed among the excluded readers with that reason rather than given a target

#### Scenario: Inventory, seed inputs and fuzz targets agree

- **WHEN** the checks run
- **THEN** every inventory row that is replayed has a non-empty directory of committed seed inputs, every seed or regression directory names a row, and every on-demand fuzz target names a seed directory
- **AND** any of the three without its counterpart turns a check red

### Requirement: An oracle decides whether the reader's answer is right

Each target SHALL assert more than the absence of a crash: a round trip where an encoder exists, a differential against a pinned reference where one exists, canonical acceptance where the reader is documented as strict, and stated structural invariants otherwise.

#### Scenario: Round trip

- **WHEN** a reader has a writer, in the product or written for the test from the format's documentation
- **THEN** reading what the writer produced returns what was written

#### Scenario: Differential against a pinned reference

- **WHEN** a pinned tool in the check's environment computes the same function
- **THEN** the reader's answer is compared with the tool's on every generated input
- **AND** a missing tool fails the test rather than skipping it

#### Scenario: A strict reader accepts only what its writer writes

- **WHEN** a reader's documentation says every deviation from the written form is refused or read as nothing
- **THEN** every input it accepts is one its writer could have produced
- **AND** the stamp record reader refuses a sign, a leading zero and more than one trailing newline in a number field

#### Scenario: The oracle is not re-derived through the code under test

- **WHEN** an oracle needs an encoder, a scanner or a predicate the product lacks
- **THEN** the test writes its own from the format's documentation, without calling the reader it checks

### Requirement: Every check runs bounded, deterministic property tests and replays committed inputs

The repository's single verification command SHALL run each target as a property test with a fixed seed, a stated case count and a bounded input size, and SHALL replay every committed seed and regression input, within the existing unit test check and without making it more than a small check.

#### Scenario: The same tree runs the same cases

- **WHEN** the unit test check is built twice from one tree with no seed set in the environment
- **THEN** both builds generate the same inputs for every target

#### Scenario: A deeper run needs no other toolchain

- **WHEN** a person sets the case count and the seed through the property-test framework's environment variables and runs the unit tests locally
- **THEN** the same oracles run over more and different inputs with the pinned stable compiler

#### Scenario: The committed inputs are in the check's source

- **WHEN** the unit test check copies the repository into its build
- **THEN** every seed input, regression input and recorded property-test regression is present
- **AND** an empty seed directory for a replayed row fails the check

#### Scenario: The check stays small

- **WHEN** the property tests and replay are added to the unit test check
- **THEN** that check still completes within one minute on the builder
- **AND** the time before and after the addition is recorded

### Requirement: Fuzzing is on demand and its findings become committed inputs

Coverage-guided fuzzing SHALL run only when a person starts it, for a bounded time per target, and never as part of a check; an input it finds SHALL be minimized and committed as a regression input that the every-check replay runs.

#### Scenario: Running a target

- **WHEN** a person runs the fuzzing entry point with a target name and an optional number of seconds
- **THEN** that target runs for that long, sixty seconds by default, and writes any failing input to an ignored artifacts directory

#### Scenario: No check fuzzes

- **WHEN** the flake's checks are enumerated
- **THEN** none of them runs a coverage-guided fuzzer
- **AND** the fuzzing entry point is not the flake's default application

#### Scenario: A finding is promoted

- **WHEN** a fuzzing run reports a failing input
- **THEN** the minimized input is committed under the target's regression directory together with the fix
- **AND** the replay in the unit test check fails on it before the fix and passes after it

### Requirement: A reader that handles a value never echoes it

Every target over a reader that receives a decrypted or delivered value SHALL plant a fixed canary in each generated value and SHALL fail when the canary appears in any refusal's rendering.

#### Scenario: A refusal is rendered

- **WHEN** a value-handling reader refuses an input whose value carries the canary
- **THEN** neither the refusal's display form nor its debug form contains the canary

#### Scenario: An input that already holds the canary is not judged

- **WHEN** a generated or fuzzed input contains the canary before the oracle plants it
- **THEN** the oracle returns without running the reader, so a canary found in output can only have come from a value path

#### Scenario: Committed inputs and fuzzing logs are canary-free

- **WHEN** the unit test check runs, or a fuzzing run ends
- **THEN** no committed seed or regression input and no fuzzing log contains the canary
- **AND** a match fails the check or the run

### Requirement: The PEM reader is held to both encodings

The reader of stored certificates and keys SHALL have an inventory row, seed inputs, and an oracle asserting that PEM and DER convert to each other, that a chain is its leaf followed by its issuers and holds no private key, and that no refusal carries text planted outside a block, in a label or in a body.

#### Scenario: A perturbed bundle holds

- **WHEN** a bundle of certificates and a key has one byte changed or is cut short
- **THEN** each conversion either satisfies the oracle or is refused without quoting the value
