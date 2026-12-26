# kubernetes-secret-sync Specification

## Purpose

How one key of a Kubernetes Secret is kept in step with a safix entry in the cluster context the declaration names, leaving the Secret's other keys, labels and type alone.

## Requirements

### Requirement: A Kubernetes mapping converges one key of one Secret in a declared context

safix SHALL converge each mapping declared under `flake.safix.kubernetes.mappings` with the key it names, in the declared mode, through `kubectl` with the declared context and the mapping's namespace on every invocation that reads or writes a Secret.
A declaration with mappings and no context SHALL be refused.
A write SHALL leave the Secret's other keys, its labels and its type as they were, and no mode SHALL delete a key or a Secret.

#### Scenario: The Secret is absent

- **WHEN** a push names a Secret that is not there
- **THEN** a Secret of type `Opaque` holding the one key is created

#### Scenario: The Secret holds other keys

- **WHEN** a push names a key of a Secret that has others
- **THEN** `kubectl` sends a merge patch naming that key alone, and the others are as they were

### Requirement: A value reaches kubectl on standard input

A value SHALL reach `kubectl` only on standard input and leave it only on standard output, and SHALL NOT appear in an argument vector or an environment variable.

#### Scenario: A patch

- **WHEN** a push changes a key
- **THEN** no argument vector of `kubectl` contains the value or its encoding

### Requirement: A cluster that cannot serve a mapping is refused

A run SHALL refuse before any Secret is read where the server does not answer, and SHALL refuse a mapping whose Secret may not be read or, in a mode that writes, is immutable, writing nothing.

#### Scenario: No permission

- **WHEN** the server refuses to give the Secret
- **THEN** the mapping is refused, and it is not taken for an absent Secret

### Requirement: The two-way memory is outside the mapped Secret

A `two-way` mapping SHALL record a salted, slow hash of its last agreement in the Secret `<secret>.safix-sync-state` under the same key, and a declaration naming such a Secret SHALL be refused at evaluation.

#### Scenario: A pod mounts the Secret whole

- **WHEN** a two-way mapping converges
- **THEN** the mapped Secret has no key safix added
