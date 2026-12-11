## ADDED Requirements

### Requirement: A generator may be typed instead of scripted

A generator SHALL accept a type, one of `password`, `passphrase`, `mnemonic`, `hex`, `base64`, `uuid`, `command`, `rsa_private_key`, `openpgp_private_key`, `ssh_private_key`, `wireguard_private_key`, `jwk_private_key`, `age_identity` and `x509_identity`, with options named as secretspec names them, in place of a script.
A generator with no type SHALL behave exactly as before.

#### Scenario: A typed generator mints without a script

- **WHEN** an entry declares a generator with type `hex` and no script
- **THEN** `safix generate` writes a value of 64 lower-case hexadecimal characters to that entry
- **AND** the commit carries the value and its definition record together, as a script generator's mint does

#### Scenario: Defaults are secretspec's

- **WHEN** a typed generator declares no options
- **THEN** the value has the shape secretspec 0.22 documents as that type's default
- **AND** the declarations reference lists each default beside the type

#### Scenario: A script generator is unchanged

- **WHEN** a generator declares no type
- **THEN** its run, its outputs, its records and its refusals are those of a script generator

#### Scenario: Script fields on a typed generator are refused

- **WHEN** a typed generator other than `command` also declares a script, prompts, dependencies, a network grant or runtime tools
- **THEN** evaluation refuses, naming the entry and the field
- **AND** the refusal names a script generator as the form that takes those fields

### Requirement: A typed generator's options are checked at evaluation

An option the type does not take, an option given a value of the wrong kind, and a value outside the bound the declarations reference states SHALL fail evaluation naming the entry, the option and the bound.
A value outside a bound SHALL NOT be truncated or clamped.

#### Scenario: An option the type does not take

- **WHEN** a generator of type `uuid` declares the option `length`
- **THEN** evaluation fails naming the entry and `length`

#### Scenario: A bound is enforced

- **WHEN** a generator of type `passphrase` declares five words
- **THEN** evaluation fails naming the bound of six to thirty-two
- **AND** nothing is minted with a different count

#### Scenario: The same answer under either resolver

- **WHEN** the same out-of-bound declaration is read from a declaration file by the Nix resolver and by the Rust resolver
- **THEN** both refuse it
- **AND** the agreement check holds that

### Requirement: Every type states how it is minted and what it needs

The interface documentation SHALL state, for each type, whether it is minted in process, by a named tool driven with arguments safix owns, or inside the envelope, which tools it needs, and whether it can be minted without Nix.

#### Scenario: The reference answers per type

- **WHEN** the declarations reference is read for any of the fourteen types
- **THEN** it names the route, the tools and the options with their defaults and bounds
- **AND** it states each difference from secretspec's behaviour for that type

#### Scenario: A type that needs the envelope says so before it runs

- **WHEN** a generator of type `command` or `x509_identity` is run where no nix is available
- **THEN** it refuses before anything runs, naming the type and that it needs the envelope
- **AND** the generators in the same run that need no envelope are unaffected by the refusal's cause

### Requirement: Random values come only from the operating system and are sampled without bias

Every random byte a typed generator uses SHALL come from the operating system's random source, and a failure to obtain it SHALL refuse the run with nothing written.
A symbol drawn from a set SHALL be exactly uniform over that set.

#### Scenario: No fallback source

- **WHEN** the operating system's random source reports a failure
- **THEN** the run refuses with `safix::randomness_unavailable`
- **AND** no value is written and no weaker source is consulted

#### Scenario: Charset sampling is unbiased

- **WHEN** a password is drawn from a charset whose size does not divide 256
- **THEN** a byte at or above the largest multiple of the charset size is discarded and redrawn
- **AND** every symbol therefore has the same probability

#### Scenario: A mnemonic is a valid BIP-39 mnemonic

- **WHEN** a mnemonic is minted from given entropy
- **THEN** it equals the mnemonic the BIP-39 published test vectors give for that entropy
- **AND** its checksum word validates

### Requirement: Intermediate secret material is zeroed

Every buffer a typed generator fills with random bytes, a private scalar, a decoded key or a partly composed value SHALL be zeroed when it is dropped, and SHALL NOT be reallocated while it holds secret material.

#### Scenario: The value leaves as the custody type

- **WHEN** a typed generator returns a value
- **THEN** it is the plaintext custody type, which has no rendering trait
- **AND** every intermediate buffer was zeroed on drop

#### Scenario: What is outside the promise is stated

- **WHEN** the documentation of a tool-minted type is read
- **THEN** it states that the memory of the tool that minted the value is the tool's, and that files the tool wrote inside the staging root are shredded with it

### Requirement: A key type writes its public half through a declared output

A key type SHALL write each role other than its primary only to an entry that the generator's `files` names with that role.
The entry the generator is declared on SHALL receive the primary role and stay secret.

#### Scenario: A public half is published by declaration

- **WHEN** a generator of type `wireguard_private_key` names a file with role `public` and `secret = false`
- **THEN** the public key is stored in the plaintext-output tree at that entry's path
- **AND** `check` judges it by its own file, as it judges any public output

#### Scenario: An undeclared role is not written

- **WHEN** a key type's generator names no file for a role
- **THEN** that role's value is computed only where the self-check needs it and is written nowhere

#### Scenario: A role mismatch is refused at evaluation

- **WHEN** a file names a role the type does not have, two files name one role, or a role is named on a script generator
- **THEN** evaluation refuses naming the entry and the role

#### Scenario: A private role cannot be published

- **WHEN** a generator of type `x509_identity` names its `private_key` role on a file with `secret = false`
- **THEN** evaluation refuses
- **AND** the refusal states that only a public role may be written in the clear

### Requirement: A typed keypair is checked before it is written

Before validation and before anything is written, a key type SHALL re-derive or re-read each public role from the primary and refuse the run with `safix::typed_generator_mismatch` when they disagree.

#### Scenario: Matching halves are written together

- **WHEN** a generator of type `ssh_private_key` mints a key and its public line
- **THEN** the public key derived by `ssh-keygen -y` from the stored private key equals the stored public line's key
- **AND** both land in one commit

#### Scenario: Mismatched halves write nothing

- **WHEN** the tool that minted a keypair returns a public half that does not belong to the private half
- **THEN** the run refuses naming the generator and the role
- **AND** nothing is written and no definition record moves

### Requirement: A tool-minted type runs a pinned tool with arguments safix owns

A type minted by a tool SHALL run the tool safix resolves for it, outside the envelope, with an argument vector that holds no value, and SHALL refuse with `safix::generator_tool_failed` when the tool cannot be run or exits non-zero.

#### Scenario: No value on an argument vector

- **WHEN** the argument vectors of the processes a tool-minted type starts are inspected
- **THEN** none holds a private key, a seed or a scalar
- **AND** such material travels a pipe or a file inside the staging root

#### Scenario: A missing tool is named

- **WHEN** the tool a type needs cannot be started
- **THEN** the run refuses naming the generator, the tool and the environment variable that overrides it

#### Scenario: No agent outlives the mint

- **WHEN** an OpenPGP key has been minted
- **THEN** no GnuPG agent started for it remains once the staging root holding its home has been removed

### Requirement: A command generator runs only inside the envelope

A generator of type `command` SHALL run its command inside the envelope with standard input empty, take exactly its standard output as the value, and refuse output that is empty or only whitespace.
It SHALL NOT run where the envelope is unavailable.

#### Scenario: The command's reach

- **WHEN** a command generator tries to read a file in the operator's home directory or write outside the staging root
- **THEN** the read finds nothing and the write fails
- **AND** the network is absent unless the declaration grants it

#### Scenario: Whitespace is not a value

- **WHEN** a command prints only a newline
- **THEN** the run refuses with `safix::generator_produced_nothing` and nothing is written

#### Scenario: No envelope, no run

- **WHEN** a command generator is reached under the Rust resolver
- **THEN** it refuses with `safix::needs_nix` before running anything
- **AND** no flag runs it unconfined

### Requirement: The definition digest covers a typed generator's type and effective options

A typed generator's definition digest SHALL cover its type, its options after defaults are applied, and each file's role, and a script generator's digest SHALL be unchanged by this.

#### Scenario: Changing an option is drift

- **WHEN** a minted `password` generator's `length` is changed in the declaration
- **THEN** `check` reports the value's definition as drifted, naming regeneration and reverting the edit as the remedies

#### Scenario: Writing a default out is not drift

- **WHEN** a generator declared with no options is rewritten to declare its defaults explicitly
- **THEN** its digest is unchanged and `check` reports nothing

#### Scenario: Existing records keep their meaning

- **WHEN** a tree whose generators are all script generators is checked after this change
- **THEN** every recorded digest still matches and no finding appears that did not before

#### Scenario: A typed generator rotates like any other

- **WHEN** a typed generator is past its rotation deadline or is the head of a cascade
- **THEN** `rotate --due` and `generate --regenerate` re-mint it and everything derived from it, in the plan's order, with the one confirmation

### Requirement: A declaration file's `type` and `generate` declare a typed generator

An entry in a declaration file with `type` and an enabled `generate` SHALL declare the typed generator of that type with the `generate` table's options, and its `files` key SHALL name the generator's further outputs as the Nix surface does.
`type` without `generate` SHALL mint nothing.

#### Scenario: The two surfaces agree

- **WHEN** one declaration file is resolved by the Nix resolver and by the Rust resolver
- **THEN** the typed generators in both projections are equal, field for field, including the effective options and the roles

#### Scenario: Generation is a verb, not a side effect

- **WHEN** a delivery verb meets an entry whose generated value does not exist yet
- **THEN** it refuses naming `safix generate`
- **AND** nothing is minted or committed by that verb

## MODIFIED Requirements

### Requirement: Generation refuses without a sandbox backend

When no sandbox backend is available, generation SHALL refuse before any fragment runs, naming the backend it looked for and what supplies it.
The refusal SHALL NOT be convertible into an unsandboxed run.
A run whose generators include no fragment SHALL NOT probe for a backend and SHALL NOT need nixpkgs.

#### Scenario: The refusal precedes every fragment

- **WHEN** generation starts on a machine where the platform's backend is unavailable
- **THEN** it refuses before the first fragment runs
- **AND** the refusal names the missing backend and its remedy

#### Scenario: An unsupported platform is told so

- **WHEN** generation starts on a platform with no backend at all
- **THEN** the refusal says the platform has no envelope
- **AND** nothing runs unsandboxed in its place

#### Scenario: A run with no fragment needs no envelope

- **WHEN** every generator in a run is typed, none is `command` or `x509_identity`, and none declares a validation fragment
- **THEN** the run mints on a machine with no backend and no nix
- **AND** a run that includes any fragment still probes once, before the first generator
