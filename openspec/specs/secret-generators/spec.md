# secret-generators Specification

## Purpose

How a value can write itself: the generator vocabulary, the pipe-only path a generated value travels, the read-once descriptors that carry prompts and dependencies, the rotation cascade that a dependency enrols its generator in, the refusals that keep the generator graph runnable, and the honest limit of what the tool can promise about a script it does not sandbox.

## Requirements

### Requirement: A generated value travels a pipe where a pipe is possible, and a private staging file where it is not

A generated value SHALL NOT reach an argument vector or an environment variable at any point. It SHALL reach a file only inside the private staging root that `plaintext-staging` governs, and SHALL travel a pipe on every other leg of its journey.

#### Scenario: The write leg is still a pipe

- **WHEN** a produced value is handed to the encrypting backend
- **THEN** it travels a pipe
- **AND** it does not appear in that process's argument vector or environment

#### Scenario: The staging root is the only filesystem the value reaches

- **WHEN** the filesystem locations a value occupies during a run are enumerated
- **THEN** each is inside the private staging root
- **AND** none is outside it

#### Scenario: The exception is named rather than implied

- **WHEN** this requirement is read
- **THEN** it states that the generator contract is a filesystem contract and that the earlier absolute no longer holds
- **AND** it names what stands in its place

#### Scenario: What the runtime does not control

- **WHEN** a generator whose declaration grants the network moves a value over the connection the declaration opens
- **THEN** that movement is outside what the runtime shreds or observes
- **AND** the interface documentation states this beside the declaration, rather than disclaiming containment on the default path the envelope now enforces

### Requirement: Prompts and dependencies arrive as files in named directories

A generator's prompted answers SHALL arrive one per file under a `prompts` directory keyed by prompt name, and a dependency's outputs SHALL arrive under an `in` directory keyed first by dependency name and then by output name.

#### Scenario: A prompt is addressed by key

- **WHEN** a generator declares a prompt
- **THEN** the answer is readable at the path formed from the prompts directory and the prompt's key
- **AND** the file holds exactly what the operator supplied, with nothing added and nothing removed

#### Scenario: A dependency is addressed by dependency and output

- **WHEN** a generator declares a dependency
- **THEN** each of that dependency's outputs is readable at the path formed from the input directory, the dependency's name, and the output's name

#### Scenario: The prompts directory exists only when prompts are declared

- **WHEN** a generator declares no prompts
- **THEN** no prompts directory is created and the variable naming it is unset

#### Scenario: The script's working directory is the staging root

- **WHEN** a generator script runs
- **THEN** its working directory is the root containing the input, output and prompts directories

#### Scenario: A generator still cannot consume another's answers

- **WHEN** a generator script reads its standard input to end of input
- **THEN** no later generator's prompt is left unanswered
- **AND** the reason is that answers are files rather than a shared stream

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

### Requirement: The generator graph is runnable or evaluation fails

A cycle, a self-dependency, or two generators producing one output SHALL fail evaluation with the offending declarations named.

#### Scenario: A cycle

- **WHEN** a set of generators forms a dependency cycle
- **THEN** evaluation fails with the cycle printed
- **AND** the message states that the alternative is a run that fails part-way through with values already committed

#### Scenario: A self-dependency

- **WHEN** a generator depends on an output of its own run
- **THEN** evaluation fails naming it directly rather than reporting a cycle of length one

#### Scenario: Two producers for one value

- **WHEN** a name is produced by one generator and also carries a generator of its own, or is named by a second generator
- **THEN** evaluation fails naming both producers
- **AND** the message states that whichever ran last would win, and which ran last is not a declaration

### Requirement: One generator may mint several related values, each written to a declared output path

A generator SHALL declare its outputs by name, SHALL write each to the path formed from the output directory and that name, and the runtime SHALL refuse the whole run if any declared output is absent when the script exits.

#### Scenario: Each declared output has its own file

- **WHEN** a generator declaring several outputs runs
- **THEN** each output is read from its own file under the output directory

#### Scenario: A missing output refuses the run and says what was produced

- **WHEN** a declared output is absent after the script exits
- **THEN** the run is refused
- **AND** the refusal names the missing output
- **AND** it lists what the output directory did contain

#### Scenario: Nothing is written until every output is present

- **WHEN** a generator's outputs are checked for presence
- **THEN** the check completes for all of them before any value is encrypted or written

#### Scenario: A generator's outputs share one audience and so one file

- **WHEN** a generator's declared outputs are resolved
- **THEN** they resolve to one audience
- **AND** a multi-output write is therefore one staged document and one rename

### Requirement: A validation script refuses the write before anything is written

A generator SHALL be able to declare a validation fragment that receives each candidate value and refuses the whole run on a non-zero exit.

#### Scenario: A candidate is judged before it is stored

- **WHEN** a validation fragment exits non-zero for any candidate
- **THEN** the whole run is refused and nothing is written
- **AND** nothing has to be undone, because the values were still only in memory

#### Scenario: One fragment covers several outputs

- **WHEN** a generator writes several outputs
- **THEN** the fragment is told which output is being judged
- **AND** it runs in the same environment, with the same runtime tools, as the script that produced the value

### Requirement: Runtime tool names are resolved by a check, not at rotation time

A generator's runtime tools SHALL be declared as names resolved against the package set by a check, so that a misspelling fails a build rather than an operator's rotation.

#### Scenario: A misspelled tool name

- **WHEN** a generator names a runtime tool that does not resolve
- **THEN** a check fails naming the generator and the unresolved name
- **AND** the failure occurs at build time rather than when the generator is next run

#### Scenario: Why the names are strings

- **WHEN** the choice of strings over package references is documented
- **THEN** it states that the whole generator travels to the command as structured data read from a single evaluation
- **AND** that a package reference cannot cross that boundary

### Requirement: A generator's share is derived from its outputs and disagreement is refused

A generator SHALL carry a read-only `share` that is true exactly when every entry it writes is shared, and evaluation SHALL refuse a generator whose outputs disagree.

#### Scenario: Share is not authored on the generator

- **WHEN** a consumer attempts to set share on a generator directly
- **THEN** evaluation refuses
- **AND** the refusal names the entry-level field that decides it

#### Scenario: Disagreeing outputs are refused by name

- **WHEN** a generator writes one shared entry and one that is not
- **THEN** evaluation refuses
- **AND** the refusal names both outputs and which side each is on
- **AND** it states the remedy: two generators, the second depending on the first

#### Scenario: The derived value is what the bridge compares

- **WHEN** a generator's share is read for comparison against another system's generator
- **THEN** the value read is the derived one
- **AND** no second authoring surface exists for the same fact

### Requirement: The retired descriptor interface is refused at evaluation with the rewrite

Evaluation SHALL refuse a generator written against the retired descriptor interface, naming this change and stating the mechanical rewrite, rather than allowing it to fail at runtime.

#### Scenario: A descriptor-shaped input reference is refused

- **WHEN** a generator's script references an input by the retired descriptor spelling
- **THEN** evaluation refuses
- **AND** the refusal states the replacement for a prompt and the replacement for a dependency

#### Scenario: A script that writes no output is refused before it runs

- **WHEN** a generator's script never references the output directory
- **THEN** evaluation refuses
- **AND** the reason is recorded: the runtime symptom would otherwise be a missing-output refusal that names the symptom rather than the interface change

#### Scenario: The refusal is retained after the fleet has migrated

- **WHEN** the retention of these refusals is considered
- **THEN** they are kept
- **AND** the reason is recorded: they cost a string comparison during evaluation, and what they prevent is a generator that silently produces no value or reads an empty input

#### Scenario: No compatibility mode exists

- **WHEN** the runtime is searched for a path that executes the retired interface
- **THEN** none is found
- **AND** the reason is recorded: the two interfaces differ in custody rather than in spelling, so a run containing both would hold the weaker property while the per-generator documentation claimed the stronger one

### Requirement: A fragment runs inside the envelope by default

A generator's script and its validation fragments SHALL run inside a sandbox in which the staging root is the only writable path, the nix store is readable, and the network is absent.
The envelope SHALL match the one clan's default executor applies, so that a fragment written against the shared interface runs under either system's default executor without modification.

#### Scenario: A write outside the staging root fails

- **WHEN** a fragment writes to a path outside its staging root
- **THEN** the write fails inside the envelope
- **AND** the run refuses with that fragment's own failure rather than storing a partial result

#### Scenario: The network is absent

- **WHEN** a fragment with no declared escape attempts a network connection
- **THEN** the attempt fails
- **AND** no traffic leaves the envelope

#### Scenario: The declared tools still run

- **WHEN** a fragment invokes a tool its generator's `runtimeInputs` names
- **THEN** the tool runs from the read-only store

#### Scenario: The pipe legs are unchanged

- **WHEN** a validation fragment judges a candidate value
- **THEN** the candidate arrives on standard input exactly as it does outside the envelope
- **AND** a prompted answer still arrives as a file under the prompts directory

### Requirement: The network is granted by declaration and by nothing else

A generator SHALL reach the network only when its own declaration says so.
The declaration SHALL re-share the network and nothing else: the filesystem confinement of the envelope stays in force.
An invocation-level switch for suspending the envelope SHALL NOT exist.

#### Scenario: The declared escape opens the network only

- **WHEN** a generator whose declaration grants the network runs
- **THEN** the fragment reaches the network
- **AND** a write outside the staging root still fails

#### Scenario: No flag suspends the envelope

- **WHEN** an invocation passes `--no-sandbox` or any equivalent
- **THEN** the invocation is refused as carrying an unknown flag

#### Scenario: The audit reads the tree

- **WHEN** an operator asks which generators may reach the network
- **THEN** the declarations answer the question at evaluation, with no runtime consulted

### Requirement: Generation refuses without a sandbox backend

When no sandbox backend is available, generation SHALL refuse before any fragment runs, naming the backend it looked for and what supplies it.
The refusal SHALL NOT be convertible into an unsandboxed run.
A run whose generators include no fragment and no conversion SHALL NOT probe for a backend, and a run that includes no fragment SHALL NOT need nixpkgs.

#### Scenario: The refusal precedes every fragment

- **WHEN** generation starts on a machine where the platform's backend is unavailable
- **THEN** it refuses before the first fragment runs
- **AND** the refusal names the missing backend and its remedy

#### Scenario: An unsupported platform is told so

- **WHEN** generation starts on a platform with no backend at all
- **THEN** the refusal says the platform has no envelope
- **AND** nothing runs unsandboxed in its place

#### Scenario: A run with no fragment needs no envelope

- **WHEN** every generator in a run is typed, none is `command`, `x509_identity`, `pkcs12_keystore` or `reencoded_private_key`, and none declares a validation fragment
- **THEN** the run mints on a machine with no backend and no nix
- **AND** a run that includes any fragment still probes once, before the first generator

#### Scenario: The probe asks the question a fragment asks

- **WHEN** the platform's backend runs but will not apply the envelope a fragment gets, as a macOS runner applies `(allow default)` and refuses the fragment's deny-by-default profile
- **THEN** generation refuses with `sandbox_unavailable` before the first fragment runs
- **AND** the probe's answer came from a command that does nothing, spawned through nix inside the validation fragment's own envelope, on linux and on darwin alike

### Requirement: Minting records the definition it minted under

A generated value SHALL be accompanied by a committed, plaintext record carrying a digest of the generator definition that produced it, written in the same commit as the value and refreshed whenever the value is regenerated.
The digest SHALL be computed over the definition alone; no value and no derivative of a value appears in the record.

#### Scenario: The record rides the mint's own commit

- **WHEN** a generator mints or regenerates a value
- **THEN** the definition record is written in the same commit as the value
- **AND** a mint interrupted before the commit leaves neither

#### Scenario: The record is about the definition, never the value

- **WHEN** the record's content is inspected
- **THEN** it derives from the generator's declaration alone
- **AND** two mints of different values under one definition produce the same record

### Requirement: The definition record's path is computed once, by the declaration-side resolver

A definition record's path SHALL be computed in exactly one place — the declaration-side resolver — and carried to the runtime on every placement, so that the runtime never constructs a storage path of its own.

#### Scenario: The record does not live where its meaning would lie

- **WHEN** the record's path is inspected
- **THEN** it is under the generator-record root and under neither of the other two storage roots
- **AND** the three roots' non-overlap is refused at evaluation, so this holds for every configuration rather than only for the default spellings

#### Scenario: The record's root is the consumer's to name

- **WHEN** the generator-record root is set to a value other than its default
- **THEN** every definition record resolves under it
- **AND** the record's shape below the root — one leaf per generated value, keyed by owner or audience and the output's name — is unchanged

#### Scenario: One implementation of the layout

- **WHEN** a definition record's path is produced for a placement
- **THEN** it is the path the resolver emitted on that placement
- **AND** the runtime reconstructs no part of it, whether or not a vault is declared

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

### Requirement: A darwin fragment may read its own descriptor directory and nothing more of /dev/fd

The darwin envelope SHALL allow a fragment to read `/dev/fd` and the entries under it, and SHALL grant no other access to them.
`/dev/fd` lists only the calling process's own descriptors, and opening `/dev/fd/N` duplicates descriptor N with no more access than it already carries, so the allowance exposes nothing the fragment does not already hold.

#### Scenario: A fragment lists its own descriptors on darwin

- **WHEN** a fragment inside the darwin envelope expands `/dev/fd/*`
- **THEN** it reads the numbers of its own open descriptors

#### Scenario: The allowance is read-only and stands alone

- **WHEN** the darwin profile is constructed
- **THEN** it holds `(allow file-read* (literal "/dev/fd") (subpath "/dev/fd"))`
- **AND** no other rule names `/dev/fd`

### Requirement: A fragment has no terminal

A generator's script and its validation fragments SHALL run with no controlling terminal and with no descriptor on a terminal.
A fragment's standard output and standard error SHALL be pipes whose contents safix copies to its own standard output and standard error.
A script's standard input SHALL be empty, and a prompt's answer SHALL reach it only as a file under the prompts directory.

#### Scenario: Typed input is out of a fragment's reach

- **WHEN** the operator types at the terminal safix runs in while a fragment runs
- **AND** the fragment reads `/dev/tty`, `/dev/console` and each of its standard descriptors
- **THEN** none of those reads returns a typed byte

#### Scenario: A fragment draws on the screen only through its output

- **WHEN** a fragment writes to `/dev/tty`, to `/dev/console`, to its standard output and to its standard error
- **THEN** what it wrote to its standard output and standard error reaches safix's standard output and standard error
- **AND** nothing it wrote to `/dev/tty` or `/dev/console` reaches the terminal

#### Scenario: An interrupt still ends the fragment

- **WHEN** the operator interrupts a run while a fragment runs
- **THEN** the fragment ends with the run and the run exits with the interrupt's status

### Requirement: A dhparams generator writes checked Diffie-Hellman parameters

A typed generator of type `dhparams` SHALL write a PKCS#3 `DH PARAMETERS` PEM, either an RFC 7919 group named by `group` or a fresh safe prime of `bits` when `group` is `generated`.
The parameters SHALL be checked against the declaration before anything is written.

#### Scenario: A named group is the published one

- **WHEN** an entry declares `type = "dhparams"` with `group = "ffdhe2048"` and `safix generate` runs
- **THEN** the stored value is the RFC 7919 `ffdhe2048` parameters

#### Scenario: A generated group asks for a prime of the declared size

- **WHEN** an entry declares `group = "generated"` with `bits = 2048`
- **THEN** `openssl` is run as `openssl dhparam -outform PEM 2048`, with nothing secret in its arguments

#### Scenario: Parameters of the wrong size are refused

- **WHEN** the tool returns parameters whose prime is not of the declared size
- **THEN** the run is refused with `safix::typed_generator_mismatch`
- **AND** nothing is written or committed

### Requirement: A multiline-hidden prompt reads several lines without echo, twice

A prompt of type `multiline-hidden` SHALL be read on a terminal with echo off and the input typed before it discarded, twice, each entry ended by the terminal's end-of-file character.
Its answer SHALL be the lines entered joined by newlines: an end-of-file at the start of a line SHALL NOT add the newline before it, and one after part of a line SHALL end the entry with that part as its last line.
On a stream its answer SHALL be every line up to one reading `EOF`, joined the same way, read once.

#### Scenario: A pasted key is read twice and joined

- **WHEN** an operator types two lines, a return and `^D`, and then the same again
- **THEN** neither line appears on the terminal
- **AND** the answer is the two lines with one newline between them and none after

#### Scenario: Two entries that differ are refused

- **WHEN** the second entry differs from the first
- **THEN** the run is refused with `safix::entries_differ` and nothing is written

#### Scenario: A stream answers it and the prompt after it

- **WHEN** standard input carries two lines, a line reading `EOF`, and one more line, and the run has no terminal
- **THEN** the `multiline-hidden` answer is the two lines joined by a newline
- **AND** the next prompt is answered with the line after the marker

### Requirement: A run without a terminal answers its prompts from one stream

A run with no controlling terminal SHALL read every prompt's answer and every confirmation from standard input, in the order it asks them: generators in dependency order, and a generator's prompts in the byte order of their names.
A run with a controlling terminal SHALL read them from the terminal even when standard input is redirected.

#### Scenario: Two prompts from one stream

- **WHEN** a generator declares a `multiline-hidden` prompt `key` and a `line` prompt `label`, and a run without a terminal is given two lines, a line reading `EOF`, and one more line
- **THEN** `key` is answered with the two lines and `label` with the last line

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

### Requirement: Generators are selected by tag

A generator MAY carry tags, each a name matching `[a-z0-9][a-z0-9_-]*`, and `safix generate --tag <tag>` SHALL run exactly the person's generators carrying one of the named tags, in dependency order.
A tag SHALL NOT be part of the definition digest.

#### Scenario: A tag selects its generators alone

- **WHEN** two of three generators carry the tag `tls` and `safix generate --tag tls` runs
- **THEN** those two run and the third does not

#### Scenario: An unknown tag is refused

- **WHEN** `--tag` names a tag none of the person's generators carries
- **THEN** the run is refused with `safix::unknown_tag`, listing the tags that are carried
- **AND** nothing is written

#### Scenario: A malformed tag is refused at evaluation

- **WHEN** a generator carries a tag that is not a name
- **THEN** evaluation fails in the nix resolver and in the resolver built into `safix`, naming the generator and the tag

#### Scenario: Editing tags asks for no regeneration

- **WHEN** a generator's tags change and nothing else does
- **THEN** its definition digest is unchanged and `check` reports no drift

### Requirement: A keystore is derived from a key, its certificate and an optional chain

A typed generator of type `pkcs12_keystore` SHALL write a PKCS#12 file holding the private key, the certificate and the chain of the entries its `key`, `certificate` and `chain` options name, under the password the entry named by `password` holds.
An empty password SHALL be written only for `empty_password = true`.
The value SHALL be the file itself in a `binary` or `age` entry and one line of base64 of it in any other.

#### Scenario: What went in is what comes out

- **WHEN** a keystore is generated from an RSA, an EC or an Ed25519 key, its certificate and two issuers
- **THEN** OpenSSL opens it with the password and gives back that key, that certificate and those issuers in that order

#### Scenario: Java reads it

- **WHEN** `keytool` lists a generated keystore with its password
- **THEN** it reports one private key entry under the friendly name, with the certificate and its chain

#### Scenario: No password and no word for it

- **WHEN** a declaration names neither `password` nor `empty_password = true`, or both
- **THEN** evaluation refuses it in both resolvers

### Requirement: A keystore has one encryption profile

A keystore SHALL be encrypted with AES-256-CBC under PBKDF2 with HMAC-SHA-256, SHALL be protected by a SHA-256 MAC, and SHALL use 200,000 iterations for each, with no option for another profile.

#### Scenario: OpenSSL describes the file

- **WHEN** `openssl pkcs12 -info` describes a generated keystore
- **THEN** both encrypted parts are PBES2, PBKDF2, AES-256-CBC, 200000 iterations and hmacWithSHA256, and the MAC is sha256 with 200000 iterations

### Requirement: A private key is re-encoded without becoming another key

A typed generator of type `reencoded_private_key` SHALL write the key of the entry `key` names as PKCS#8, as PKCS#1 for an RSA key, or as SEC1 for an EC key, as `format` says.
A key that has no such form SHALL be refused naming its algorithm.

#### Scenario: There and back

- **WHEN** a PKCS#1 key is re-encoded as PKCS#8 and that as PKCS#1
- **THEN** the last holds the DER of the first

#### Scenario: An Ed25519 key

- **WHEN** the source is an Ed25519 key
- **THEN** the run is refused saying it has one form, which it is already in

### Requirement: A derived value names its sources and depends on them

The entries the options of `pkcs12_keystore` and `reencoded_private_key` name SHALL be projected as the generator's dependencies by both resolvers, and an authored `dependencies` SHALL stay refused.
In a declaration file an option SHALL name the declaration key of a stored entry of the same profile.

#### Scenario: A source is written later

- **WHEN** a source is written after the value was derived
- **THEN** `check` reports `safix::check::derived_value_stale`
- **AND** `safix generate --regenerate` renews the value and clears the report

#### Scenario: The two surfaces agree

- **WHEN** one declaration file declaring both types under two profiles is resolved by the Nix resolver and by the Rust resolver
- **THEN** the placements and the plans are equal, the order included

#### Scenario: Two conversions name each other

- **WHEN** each of two generators names the other as its source
- **THEN** both resolvers refuse the declaration as a cycle

### Requirement: A derived value reaches nobody its sources do not reach

Evaluation SHALL refuse a `pkcs12_keystore` or `reencoded_private_key` generator whose entry has a recipient that a source stored encrypted does not have, naming the source and who cannot read it.

#### Scenario: The keystore alone is granted

- **WHEN** alice grants bob the keystore and not its key
- **THEN** both resolvers refuse the declaration, naming the key and bob

#### Scenario: Everything in it is granted

- **WHEN** alice grants bob the keystore and each encrypted source
- **THEN** the declaration resolves

### Requirement: A source is judged by name before anything is written

A source that is not what the option naming it takes SHALL be refused with `safix::generator_source_refused`, naming the option, the entry and what is wrong, quoting nothing the entry holds, with nothing written.

#### Scenario: Sources that do not belong together

- **WHEN** the certificate certifies another key, the chain is out of order, the chain holds the certificate itself or a private key, or the chain holds no certificate
- **THEN** the run is refused naming that entry

#### Scenario: Keys that cannot be used

- **WHEN** the key is encrypted, is in OpenSSH's format, is of an unsupported algorithm or is not a key
- **THEN** the run is refused naming which

#### Scenario: A password OpenSSL would shorten

- **WHEN** the password holds a line break or a NUL, or is longer than 1023 bytes
- **THEN** the run is refused, because the keystore would open with another password than the entry holds

### Requirement: A PKCS#12 file is never a source

A source holding a PKCS#12 file, in DER or in base64, SHALL be refused with `safix::pkcs12_not_imported`, giving the reason and the OpenSSL commands that extract the key, the certificate and the chain as PEM.

#### Scenario: A keystore named as a key

- **WHEN** an option names an entry holding a PKCS#12 file, one safix wrote included
- **THEN** the run is refused before OpenSSL reads the file, and nothing is written

### Requirement: A conversion runs OpenSSL in the envelope without nix

A `pkcs12_keystore` or `reencoded_private_key` generator SHALL run the OpenSSL safix resolves for itself inside the envelope a script gets, with no network, an empty environment but for OpenSSL's configuration path, and no value in an argument vector.
It SHALL need no nix, and where the envelope cannot be applied the run SHALL refuse with `safix::sandbox_unavailable` before any generator mints.

#### Scenario: A project with no nix

- **WHEN** both types are declared in a `safix.toml` and `safix generate` runs where nix cannot be started
- **THEN** both mint

#### Scenario: What a process list shows

- **WHEN** the argument vectors and environments of the processes a conversion starts are recorded
- **THEN** they hold paths and option names, and neither the password nor any part of the key

### Requirement: A derived value is read back before it is stored

A result of either type SHALL be read back through OpenSSL and compared with its sources before it is stored, and a difference refused with `safix::typed_generator_mismatch`.

#### Scenario: A keystore that is not its sources

- **WHEN** the keystore, opened with its password, gives back another key, certificate or chain than the sources hold
- **THEN** the run is refused and nothing is written
