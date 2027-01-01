# safix-cli Specification

## Purpose

The secret lifecycle command: by-name value operations, explicit migration and identity artifacts, byte-preserving transport, recipient-policy boundaries and stable refusal codes.

## Requirements

### Requirement: One command covers the lifecycle, by name and never by file

The safix command SHALL retain its existing lifecycle verbs and add migrate and identity custody operations. Ordinary secret operations SHALL continue to address declaration names. Installation, explicit migration plans and identity backup/restore SHALL address their input artifacts rather than inventing declaration names for them.

#### Scenario: The explicit migration boundary
- **WHEN** an operator invokes migration with a versioned plan
- **THEN** that plan names the source, destination, recipient and deployment contracts to verify
- **AND** ordinary set and get operations continue resolving files from names

#### Scenario: Addressing a secret

- **WHEN** an operator sets, reads, or generates a value
- **THEN** they name the secret
- **AND** the file and the key within it are resolved from the declarations

#### Scenario: Choosing is a way of naming

- **WHEN** an operator chooses an entry from those offered rather than typing its name
- **THEN** the run proceeds exactly as though the chosen name had been given as an argument
- **AND** no file is named at any point

#### Scenario: The subcommand set is closed

- **WHEN** an unrecognised subcommand is given
- **THEN** the command fails naming the subcommands it accepts
- **AND** that list includes every supported verb, including identity and migrate

#### Scenario: Runtime dependencies are pinned into the command

- **WHEN** the command runs
- **THEN** its default tool paths come from its own closure
- **AND** explicit upstream identity and GnuPG executable settings retain their documented precedence

#### Scenario: Installation names its manifest rather than a secret

- **WHEN** the help for `install` is read
- **THEN** it states that the manifest path is its argument because a manifest is a build product, not a declaration, and nothing in the declarations names it
- **AND** it states that the verb resolves no secret by name, so the by-name rule has nothing to apply to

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

### Requirement: The content half cannot alter the policy

Ordinary value-writing commands SHALL use only the declared audience and SHALL refuse inspectable SOPS recipient drift before mutation. They SHALL NOT add recipients to declarations. Raw age writes SHALL use the declared audience without claiming to verify the inaccessible previous recipient roster; explicit migration MAY name a different target audience and SHALL independently verify it.

#### Scenario: Setting a value grants nothing

- **WHEN** a value is written
- **THEN** the recipients used are those the file's own metadata or the committed policy already declares
- **AND** no run adds a recipient to the declared audience

#### Scenario: Policy changes go through one subcommand

- **WHEN** the recipient policy must change
- **THEN** the change comes from the declarations, applied by the reconciling subcommand
- **AND** that subcommand regenerates the policy before re-wrapping, never the other way round

### Requirement: `check` diffs intent against reality and `fix` reconciles what is reconcilable

`check` SHALL be read-only and SHALL report each finding with the command that resolves it.
`fix` SHALL regenerate the policy and re-wrap the governed files to the audiences declared, and SHALL name what needs a human rather than attempting it.

#### Scenario: A finding carries its remedy

- **WHEN** `check` reports a finding
- **THEN** the report includes the command that fixes it
- **AND** the report distinguishes what `fix` can reconcile from what requires a keyholder

#### Scenario: `check` needs no identity it does not have

- **WHEN** `check` examines a file the operator holds no identity for
- **THEN** it answers from the document's structure rather than its contents
- **AND** it does not attempt decryption

#### Scenario: `fix` is not revocation

- **WHEN** `fix` re-wraps files after an audience narrows
- **THEN** its output states that this aligns ciphertext with policy
- **AND** states that revoking means minting a new value, naming the command that does so

#### Scenario: `list` shows what a person holds

- **WHEN** `list` runs
- **THEN** it reports each secret's origin, the file it resolves to, whether it has a generator, and whether it is shared

### Requirement: `keygen` belongs to the person and `adduser` to the operator

`keygen` SHALL mint an identity on the machine of the person who will hold it.
`adduser` SHALL scaffold a declaration for a person from a public recipient they supply, and SHALL mint nothing.

#### Scenario: Onboarding requires a public key only

- **WHEN** a person is onboarded
- **THEN** the only material they provide is a public recipient, or the public key it derives from
- **AND** the derivation is reproducible by anyone holding that public key alone

#### Scenario: `adduser` mints nothing

- **WHEN** `adduser` runs
- **THEN** it creates no key, no password material, and no secret value
- **AND** its help text states this

#### Scenario: Only the recipient's shape is checked

- **WHEN** a recipient is supplied
- **THEN** its shape is validated
- **AND** the help text states that whether anyone holds the private half is not knowable from the operator's machine

#### Scenario: A recipient requiring interaction is refused for the primary field

- **WHEN** a recipient that requires a physical interaction to decrypt is supplied as the primary recipient
- **THEN** it is refused
- **AND** the message directs it to the further-recipients field, because activation decrypts without interaction

#### Scenario: A newly declared person holds nothing

- **WHEN** `adduser` completes
- **THEN** the person's declarations are empty, so no audience includes them and no rule is emitted for them yet
- **AND** the output names the sequence that gives them their first secret

#### Scenario: --show prints the operator's own public recipient and mints nothing

- **WHEN** `keygen --show` runs
- **THEN** it prints the public recipient derived from the identity already minted on this machine
- **AND** it mints no identity, appends nothing to the keys file, and writes nothing
- **AND** when no identity exists yet on this machine, it refuses, naming plain `keygen` as the remedy

### Requirement: check reports a value minted under a definition that has changed

`safix check` SHALL report a finding for every generated value whose recorded definition digest no longer matches the current declaration, naming the entry and both remedies: regenerate the value, or revert the declaration edit.
A value with no record predates the record and SHALL NOT be a finding.

#### Scenario: An edited definition is reported

- **WHEN** a generator's declaration changes after its value was minted
- **THEN** `check` reports the entry as minted under a definition that no longer exists
- **AND** the finding names regeneration and reverting the edit as the remedies
- **AND** the finding carries no value

#### Scenario: Regeneration clears the finding

- **WHEN** the value is regenerated under the current declaration
- **THEN** the finding is gone on the next `check`

#### Scenario: A capability grant is a definition change

- **WHEN** a generator's network grant flips after its value was minted
- **THEN** `check` reports the entry as minted under a definition that no longer exists
- **AND** the record stays put until a regeneration adopts the grant or the flip is reverted

#### Scenario: What is out of scope stays quiet

- **WHEN** an entry has no generator, or a generated value has no record
- **THEN** no drift finding exists for it

### Requirement: set reads a stream when one is offered

`safix set` SHALL read the value from standard input when standard input is not a terminal, storing the bytes exactly as received, with no prompt and no confirmation.
When standard input is a terminal, the hidden double prompt SHALL remain the behaviour.

#### Scenario: A piped value is stored as its own bytes

- **WHEN** a value is piped into `safix set <name>`
- **THEN** the stored bytes are exactly the piped bytes
- **AND** nothing prompts and nothing asks for confirmation
- **AND** the value reaches no argument vector and no environment variable

#### Scenario: Empty input keeps its refusal

- **WHEN** the pipe yields no bytes
- **THEN** the write is refused as an empty value, exactly as an empty prompt is

#### Scenario: The terminal path is unchanged

- **WHEN** standard input is a terminal
- **THEN** the hidden prompt, the confirmation, and the single-line contract hold as they do today

### Requirement: Scaffolding verbs honour the delegation records

When the target person declares `managedBy`, `enroll` and the record-editing half of onboarding SHALL refuse an acting identity that is not among that organization's managers, reading the acting identity from the same git identity the resulting commit carries, and a permitted scaffold's commit SHALL record the organization context.
When the target declares no `managedBy`, the verbs SHALL behave exactly as before.

#### Scenario: A manager scaffolds and the record says so

- **WHEN** alice, a manager of acme, enrolls a card for bob, who declares `managedBy` acme
- **THEN** the scaffold proceeds and its commit records the acme context

#### Scenario: An outsider is refused before anything is edited

- **WHEN** mallory, no manager of acme, attempts the same scaffold
- **THEN** the verb refuses before editing any file, naming the organization and where its managers are declared

#### Scenario: Unmanaged people are untouched by the feature

- **WHEN** the target person declares no `managedBy`
- **THEN** the verb neither reads nor mentions delegation

### Requirement: Group membership is a verb with the narrowing disclosure

`safix group add <group> <subject>` and `safix group remove <group> <subject>` SHALL edit the group's declaration as text, parsed by the real parser before staging and committed, with `remove` printing the not-retroactive disclosure and naming the revocation report that will carry the shrink.
Both SHALL honour the delegation records over groups the organization's silo declarations cover, and both SHALL refuse a subject or group the fleet does not declare.

#### Scenario: An addition is one inserted line

- **WHEN** alice runs `safix group add oncall bob`
- **THEN** the group's declaration gains bob as one inserted line, parsed before staging, and the commit names the act

#### Scenario: A removal says what it does not undo

- **WHEN** alice runs `safix group remove oncall bob`
- **THEN** the edit lands and the verb prints that bob has seen what the group could read and rotation is the remedy
- **AND** the next `check` reports the shrink as the revocation it is

### Requirement: Retired and reserved verbs are recorded rather than left mysterious

The command's help SHALL state which verbs from the tool this package replaces do not exist here, and why.
Where a word this package's own vocabulary once used is retired outright, the help SHALL say so; where one is reserved for a feature not yet built, the help SHALL say that instead, so a reservation is never mistaken for an oversight.
Where a verb exists but is invoked by a machine rather than by an operator, the help SHALL say that too.

#### Scenario: The recorded absences

- **WHEN** the help text is read
- **THEN** it states that no verb delivers a value to a machine on an ongoing basis, because activation already delivers what it would, and that `run` and `env` deliver to one process or one output the operator names, once per invocation
- **AND** it states that no export verb exists, naming clan's own `export` as the bulk plaintext dump safix's design refuses to build on either side of the boundary
- **AND** it states that `env` is not that verb: it writes no file of its own choosing, prints only the entries a selection names, and refuses a terminal by default

#### Scenario: `import` is built and `export` stays retired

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
- **AND** bare `provider` is described as the verb secretspec runs rather than one an operator types, with its operator subcommands listed beside it
- **AND** no other verb is so described, so the mark means something

### Requirement: A global entry file replaces the flake for evaluation

The command SHALL accept a global `--entry <file>` option and a `SAFIX_ENTRY` environment variable naming a plain nix file, or a `safix.toml` as the requirement on declaration-file entries states.
When either names a nix file, every nix evaluation SHALL target that file — `nix eval --file <file> <attribute>` — instead of `<root>#<attribute>`, using the same attribute spellings the flake path uses.
`--entry` SHALL take precedence over `SAFIX_ENTRY` when both are given.

#### Scenario: The attribute spellings are unchanged

- **WHEN** each attribute the runtime evaluates is read under `--entry`
- **THEN** the string naming it is identical to the one read against a flake
- **AND** only how the target is built — `--file <entry> <attribute>` rather than `<root>#<attribute>` — differs

### Requirement: Entry-file equivalence is stated over each evaluated attribute

A sync target added to the runtime adds one attribute to the set every evaluation path reads, so the requirement "A global entry file replaces the flake for evaluation" SHALL be stated over each attribute the runtime evaluates rather than over a count of them, which a target change would falsify without changing any behaviour.

#### Scenario: Nested payload shapes evaluate identically under either path

- **WHEN** an entry file's declarations include at least one generator, one bridge mapping, one keepassxc mapping, and one pass mapping declaring metadata fields
- **THEN** the JSON `--entry` evaluation emits for `generatorPlan`, `bridge`, `keepassxc`, and `pass` deserializes without an unknown-field error against the same `#[serde(deny_unknown_fields)]` structs the flake path deserializes against
- **AND** the same fixture, evaluated against an equivalent flake, produces byte-identical JSON apart from any store path a generator's tooling reference embeds

### Requirement: Every verb but `generate` behaves identically under a nix entry file

Every subcommand but `generate` SHALL behave identically under a nix `--entry` as against a flake; `generate` is the documented exception.
`install` is identical under either because it evaluates no nix at all.

#### Scenario: A verb unaffected by --entry works exactly as it does against a flake

- **WHEN** `list`, `get`, `set`, `check`, `fix`, `keygen`, `adduser`, `enroll`, `group`, `audit`, `sync`, `upload`, or `edit` is run under `--entry`
- **THEN** its behaviour, output, and exit code match the same invocation against an equivalent flake
- **AND** neither git operations nor workspace root discovery change, because `--entry` governs only how declarations are evaluated

#### Scenario: A verb that evaluates nothing is trivially unaffected

- **WHEN** `install` is run with `--entry` or `SAFIX_ENTRY` set
- **THEN** it behaves exactly as without them, because its whole input is the manifest path it was given
- **AND** it performs no workspace discovery either, so a manifest installs on a machine that holds no declaring repository at all

#### Scenario: The workspace root is still found by git

- **WHEN** `--entry` or `SAFIX_ENTRY` is set
- **THEN** the repository root a run stages and commits into is still the one git reports for the current directory
- **AND** the entry file need not be inside that repository, though every declaration it makes about paths under `root` still resolves relative to whatever `root` its own expression names

### Requirement: generate requires a flake or a declared nixpkgs reference

`safix generate` SHALL refuse, before running any generator, when it is invoked under a nix `--entry` or `SAFIX_ENTRY`, no `--nixpkgs <flake-ref>` or `SAFIX_NIXPKGS` is given, and the run's order holds a generator that runs inside the sandbox: a script, a validation fragment, or a `command` or `x509_identity` generator.
A run whose order holds no such generator SHALL succeed under `--entry` with no nixpkgs reference.

#### Scenario: A declared generator refuses without a flake or a nixpkgs reference

- **WHEN** `safix generate` is run under `--entry`, the run's order holds a script generator, and neither `--nixpkgs` nor `SAFIX_NIXPKGS` is set
- **THEN** the command refuses before any generator runs
- **AND** the refusal names both remedies

#### Scenario: A user with no generator is unaffected

- **WHEN** `safix generate` is run under `--entry` for a user whose `generatorPlan.order` is empty
- **THEN** the command succeeds, having done nothing, exactly as it does against a flake

#### Scenario: Typed generators outside the sandbox need no nixpkgs reference

- **WHEN** `safix generate` is run under `--entry` and every generator in the run's order is typed, none is `command` or `x509_identity`, and none declares a validation fragment
- **THEN** the command mints them with neither `--nixpkgs` nor `SAFIX_NIXPKGS` set, as the requirement on generation without a sandbox backend states

#### Scenario: A declared nixpkgs reference lifts the refusal

- **WHEN** `safix generate` is run under `--entry` with `--nixpkgs <flake-ref>` or `SAFIX_NIXPKGS` set, and the run's order holds a script generator
- **THEN** the sandbox resolves its tools against the declared reference instead of `--inputs-from <root>`
- **AND** every generator in the order runs exactly as it would against a flake

#### Scenario: Flake mode is unaffected

- **WHEN** `safix generate` is run with neither `--entry` nor `SAFIX_ENTRY` set
- **THEN** the refusal never fires, and `--nixpkgs` and `SAFIX_NIXPKGS`, if given, are ignored, because `--inputs-from <root>` already resolves the sandbox's tools

### Requirement: The `generate` refusal names its reason and both remedies

The refusal of `safix generate` under a nix `--entry` with no nixpkgs reference SHALL name the reason — that the generator sandbox resolves its tools through a flake — and both remedies: dropping `--entry` to run against the declaring flake, or supplying `--nixpkgs`.

#### Scenario: The refusal explains itself and offers both ways out

- **WHEN** the refusal of `safix generate` under `--entry` with no nixpkgs reference is read
- **THEN** it states that a generator's sandbox resolves its own tools through nix shell, a flake-only operation, and that `--entry` points at a plain file rather than a flake
- **AND** it offers dropping `--entry` to run against the declaring flake, or adding `--nixpkgs <flake-ref>` or `SAFIX_NIXPKGS`
- **AND** its code is `safix::generate_needs_nixpkgs`

### Requirement: Browsing is a verb, and the choosing half is shared with editing

The command SHALL provide a `view [<user>] [<name>]` subcommand which, given a name, decrypts that one entry and writes it to the terminal, and, given no name, offers every entry the named user holds for selection before decrypting the chosen one.
Both verbs SHALL reach the selection through one shared implementation, so a candidate list, a match order, or a refusal cannot differ between them.

#### Scenario: `view` names an entry and gets it on the terminal

- **WHEN** an operator runs `view` with an entry's name
- **THEN** the value is decrypted and written to the terminal
- **AND** nothing is offered for selection, and no terminal is required beyond the one the value is written to

#### Scenario: `view` with no name offers what the user holds

- **WHEN** an operator runs `view` with no name
- **THEN** every entry that user holds is offered, showing the same facts `list` reports for it
- **AND** choosing one decrypts exactly that entry, as though it had been named

#### Scenario: `get` is the pipe and `view` is the terminal

- **WHEN** the two read verbs' help is read
- **THEN** each states that `get` writes the value to standard output and is what a pipeline calls
- **AND** each states that `view` writes it to the terminal and requires one only when it must offer a choice
- **AND** `get`'s own behaviour, output stream and exit code are unchanged by the existence of `view`

#### Scenario: A lone argument is a user when it names one

- **WHEN** `view` is given exactly one argument
- **THEN** it is the user when the declarations declare a user by that name, leaving the entry to be chosen
- **AND** it is otherwise the entry's name, under the default user
- **AND** an entry whose name is also a person's is reachable by naming both, and the help says so

#### Scenario: The selection is shared rather than duplicated

- **WHEN** the implementation of choosing is read
- **THEN** one function serves both verbs
- **AND** the difference between them is the candidate set alone: editing excludes public placements, because a public output is refused for editing and a refusal reachable by selection is one the choice should never have offered

### Requirement: `edit` with no name offers the user's entries except public placements

`edit` SHALL accept the same nameless form as `view`, offering the same selection over the entries that user holds excluding every public placement, and SHALL determine the operator's editor before the selection opens.

#### Scenario: `edit` with no name offers only what can be edited

- **WHEN** an operator runs `edit` with no name
- **THEN** every entry the default user holds is offered except public outputs, which `view` with no name still offers
- **AND** choosing one opens exactly that entry in the operator's editor, which was determined before anything was offered

### Requirement: Choosing without a terminal, over nothing, or by leaving are three distinct refusals

Each SHALL be its own refusal with its own code and its own prose, and none SHALL reuse the refusal enrollment raises for a missing terminal.

#### Scenario: No terminal to choose on

- **WHEN** a selection is required and no terminal can be opened, or its attributes cannot be read
- **THEN** the run is refused before anything is decrypted
- **AND** the refusal names both remedies: name the entry, or list what the user holds
- **AND** its prose is the picker's own, not the prose of the refusal a hardware enrollment raises for the same missing terminal

#### Scenario: Nothing to choose from

- **WHEN** a selection is required and the named user holds no entry
- **THEN** the run is refused naming that user
- **AND** the refusal is distinct from the terminal one, because holding nothing is a state of the declarations rather than of the session

#### Scenario: Leaving without choosing

- **WHEN** the operator leaves the selection without choosing one
- **THEN** the run ends non-zero having written no value and decrypted nothing it retained
- **AND** the terminal is left in the state it was found in
- **AND** the refusal is distinct from having nothing to choose from, because one is a choice and the other is a state

#### Scenario: A missing editor is refused before a choice is offered

- **WHEN** `edit` is run with no name and neither editor variable is set
- **THEN** the run is refused before any selection is offered and before anything is decrypted
- **AND** the reason is recorded: a refusal after a person has browsed is one that wasted their time and decrypted values for nothing

### Requirement: The preview shows one value at a time and leaves nothing behind

When a selection is offered, the runtime SHALL decrypt the highlighted entry and show a bounded rendering of its value, holding at most one decrypted value at any moment, and SHALL offer an option that suppresses the preview entirely.

#### Scenario: One value at a time

- **WHEN** the highlight moves from one entry to another
- **THEN** the previously previewed value is dropped and overwritten before the next is decrypted
- **AND** no decrypted value is retained across the move, so nothing accumulates over a long browse

#### Scenario: A decrypt happens after the operator stops moving

- **WHEN** the operator moves the highlight through several entries without pausing
- **THEN** the entries passed through are not decrypted
- **AND** the entry the operator came to rest on is

#### Scenario: The preview is bounded and sanitized

- **WHEN** a value longer or wider than the region, or containing control bytes, is previewed
- **THEN** the rendering is bounded to the region, control bytes are shown as visible placeholders, and the truncation is marked
- **AND** a value that is not valid text is described by its size rather than rendered as mojibake

#### Scenario: The preview never becomes a value the rest of the program can hold

- **WHEN** the rendering path is read
- **THEN** the decrypted value reaches the terminal writer directly, and no ordinary string or byte slice of it is produced
- **AND** the secret type's existing prohibitions on debugging, displaying and serializing a value are unchanged

#### Scenario: The preview is not written where a redirected stream would catch it

- **WHEN** a run's standard output or standard error is redirected
- **THEN** nothing the selection drew appears in either
- **AND** the chosen value, on the reading verb, appears on the terminal after the drawing region has been left, so what remains on screen is the value asked for and nothing used to find it

#### Scenario: The preview can be suppressed

- **WHEN** the suppressing option is given to either verb
- **THEN** entries are offered with the facts `list` reports and no value is decrypted until one is chosen
- **AND** the option's documentation states what it is for: a shared screen, a recording, or a session whose scrollback the operator does not control

#### Scenario: A failed preview is not a failed selection

- **WHEN** decrypting the highlighted entry fails
- **THEN** the preview region says so and the selection remains usable
- **AND** the run is not refused, because failing to show one value says nothing about the operator's ability to choose another

### Requirement: `install` takes a manifest, a check mode, and two switches

`install` SHALL accept a manifest path, `--check-mode=off|manifest|document`, `--ignore-passwd`, and `--dry-run`, and SHALL treat the host's dry-activation signal in the environment as implying `--dry-run`.
`--check-mode=manifest` SHALL validate structure without reading any ciphertext; `--check-mode=document` SHALL additionally decrypt each named document and verify each declared key resolves in it.

#### Scenario: The two checking tiers are distinguishable

- **WHEN** `install --check-mode=manifest` is run against a manifest whose documents are absent or undecryptable
- **THEN** it succeeds, because it read none of them
- **WHEN** `install --check-mode=document` is run against the same manifest
- **THEN** it fails naming the document it could not read
- **AND** the two are exercised over one manifest, so the tiers are held apart rather than asserted

#### Scenario: A check mode installs nothing

- **WHEN** either checking mode runs
- **THEN** no file is written into the store, no filesystem is mounted, and no symlink moves
- **AND** the mode is therefore usable inside a build, which is what the manifest derivation's own check phase does with it

#### Scenario: The passwd switch skips resolution rather than guessing

- **WHEN** `--ignore-passwd` is given
- **THEN** no user, group, or keys-group lookup is performed and every entry's owner and group are zero
- **AND** the reason is recorded: a sandboxed build has no such users, so a mode that guessed them would be validating a resolution it cannot perform

### Requirement: `sync` and `audit` read `pass` as a target keyword

Both verbs SHALL accept `pass` as a first argument naming a target, alongside the target keywords they already accept, and SHALL narrow the run to that target's own mappings when it is given.
Naming a mapping of one target together with a direction or mode word that target does not use SHALL be refused naming the target, as it already is for every other target.

#### Scenario: The keyword narrows the run

- **WHEN** `sync pass` or `audit pass` is run
- **THEN** only pass mappings are acted on or compared
- **AND** no other target's mappings appear in the report

#### Scenario: A bare run still covers every target

- **WHEN** either verb is run with no target named
- **THEN** pass mappings are acted on or compared alongside every other target's
- **AND** a run over a consumer declaring no pass mapping reports nothing for this target rather than refusing

### Requirement: The help names the `pass` target in the shape of every other target

The forms, help text and reports of `sync` and `audit` SHALL name the `pass` target in the same shape they name the existing ones, so the target list a reader sees in the help is the target list the dispatch accepts.

#### Scenario: The help and the dispatch agree

- **WHEN** either verb's form and help text are read
- **THEN** `pass` appears among the target keywords, with its own section stating its modes and what it converges
- **AND** the keywords the help lists are exactly the keywords the dispatch accepts

### Requirement: Every value path preserves bytes or refuses before mutation

Safix SHALL preserve arbitrary bytes on its own secret storage, generator and installation paths. Intentional empty values SHALL remain distinguishable from missing values and placeholders. Text-only external destinations SHALL refuse values they cannot represent before changing the destination.

#### Scenario: A non-UTF-8 piped value
- **WHEN** set receives bytes 00 ff fe 41 0a
- **THEN** get and installation return exactly those bytes

#### Scenario: A text-only destination
- **WHEN** synchronization sends a non-UTF-8 value to a text-only API
- **THEN** it refuses before modifying the destination

### Requirement: `migrate` recovers its own interruptions

`safix migrate <plan.json>` SHALL resume an interrupted run of the same plan, and `safix migrate --abandon <plan.json>` SHALL discard one. The help for `migrate` SHALL state that an interrupted run resumes on rerun, that `--abandon` removes what the journal records, and that a journal from a different plan is refused. It SHALL NOT advise inspecting partial outputs by hand.

#### Scenario: The help states the recovery contract
- **WHEN** the help for `migrate` is read
- **THEN** it names the journal, the rerun-to-resume behaviour and `--abandon`
- **AND** it states that sources are retained on every path, including abandonment

#### Scenario: Abandon takes exactly one plan
- **WHEN** `--abandon` is given without a plan path or with more than one
- **THEN** the verb refuses as a usage error naming the expected form

### Requirement: The picker edits its query at a caret

The picker SHALL keep a caret inside the query. Typed characters SHALL insert at the caret; Backspace SHALL delete the character before it and Delete the character under it; Left and Right SHALL move it one character; Home and End SHALL move it to either end. Every edit SHALL re-narrow the rows exactly as appending did. The help line SHALL name these keys.

#### Scenario: A mistake in the middle is fixed in place
- **WHEN** the operator moves the caret left past a mistyped character, deletes it and types the correction
- **THEN** the query reads with the correction in that position
- **AND** the rows are narrowed to the corrected query

### Requirement: Ctrl+arrows scroll the picker's columns, and only Escape or Ctrl+C cancels

Ctrl+Left and Ctrl+Right SHALL scroll the picker's columns. Escape and Ctrl+C SHALL still cancel, and an escape sequence the picker does not bind SHALL be ignored rather than cancelling.

#### Scenario: Arrows no longer scroll
- **WHEN** Left or Right is pressed with columns scrolled off-screen
- **THEN** the columns do not scroll and the caret moves
- **AND** Ctrl+Left or Ctrl+Right scrolls them

#### Scenario: An unbound sequence is not a cancel
- **WHEN** a key the picker does not bind arrives as an escape sequence, such as Page Down
- **THEN** the picker keeps running with nothing changed

### Requirement: The picker separates the list from the value and titles the list from below

The column titles SHALL be the last line of the list, directly below the alphabetically first row. Below the titles the picker SHALL draw one blank line, one rule spanning the terminal width carrying the pane's title, the decrypted value, one blank line, the query and the help. A terminal too short for the pane SHALL keep the titles beneath the rows and drop the pane, the rule and its padding together.

#### Scenario: The frame reads upward from its headings
- **WHEN** the picker draws on a terminal tall enough for the pane
- **THEN** the titles sit under the rows, the rule sits one blank line under the titles, the value follows the rule, and one blank line separates the value from the query

#### Scenario: A short terminal keeps the titles
- **WHEN** the terminal has no room for the pane
- **THEN** the rows and their titles are drawn and nothing of the pane, the rule or its padding is

### Requirement: The picker shows what matched and where it looked

For every row the query admits, the characters each term matched SHALL be emphasised inside the cell they matched. The title of every column the query searches SHALL be emphasised: a term with a field emphasises that field's title, a term without one emphasises every title, an empty query emphasises none. Exclusion terms SHALL emphasise nothing.

#### Scenario: A field term lights one column
- **WHEN** the query is `name:tok`
- **THEN** only the name title is emphasised
- **AND** in each admitted row the letters `tok` inside the name cell are emphasised and nothing else is

#### Scenario: A bare term lights every column it could match
- **WHEN** the query is `tok`
- **THEN** every column title is emphasised
- **AND** every cell containing `tok` has those letters emphasised, case-insensitively

#### Scenario: An exclusion emphasises nothing
- **WHEN** the query is `!tok`
- **THEN** admitted rows carry no emphasis and no title is emphasised for that term

### Requirement: Picker emphasis composes with the cursor and row tints and survives truncation

Emphasis SHALL compose with the cursor's reverse video and the row tints, and a line wider than the terminal SHALL be cut by visible width so no emphasis sequence is split.

#### Scenario: Emphasis survives the cut
- **WHEN** an admitted row is wider than the terminal
- **THEN** the drawn line is cut to the terminal width counted in visible characters
- **AND** every emphasis it opened is closed before the line ends

### Requirement: `rotate` and `rotation` join the closed subcommand set

The command SHALL accept `rotate` and `rotation` as subcommands, listed in its help with one line each, and `list` SHALL carry the rotation deadline as a column beside the timestamps.

#### Scenario: The verbs are discoverable
- **WHEN** the help enumerates the verbs
- **THEN** `rotate` and `rotation` appear with their forms and one-line meanings

#### Scenario: `list` carries the deadline
- **WHEN** `list` runs
- **THEN** each row shows the remaining time, `due`, or the absent marker in a column of its own

### Requirement: The encrypting backend is denied every key-service address unless the operator says otherwise

Every invocation of the encrypting backend SHALL carry `SOPS_HC_VAULT_ALLOWLIST=none` and `SOPS_AZKV_ALLOWLIST=none`, each unless the operator sets it to a non-empty value, which SHALL reach the backend unchanged.
An invocation for a run that must not inherit ambient identity material SHALL also carry neither `VAULT_TOKEN` nor `VAULT_ADDR`.
The environment reference SHALL name these behaviours and GHSA-jgf3-f6rg-8x3h.

#### Scenario: An unset allowlist is set to none

- **WHEN** a value is written to a declared secret whose file does not exist yet, with `SOPS_HC_VAULT_ALLOWLIST` and `SOPS_AZKV_ALLOWLIST` unset
- **THEN** every backend invocation the run makes, the one creating the file and the one writing the value, carries `SOPS_HC_VAULT_ALLOWLIST=none` and `SOPS_AZKV_ALLOWLIST=none`

#### Scenario: An operator's allowlist wins

- **WHEN** the same write runs with `SOPS_HC_VAULT_ALLOWLIST` or `SOPS_AZKV_ALLOWLIST` set to a non-empty value by the operator
- **THEN** every backend invocation carries exactly that value for that variable
- **AND** none carries `none` for it

#### Scenario: An isolated run hands the backend no Vault credentials

- **WHEN** an installation decrypts with `VAULT_TOKEN` and `VAULT_ADDR` present in its own environment
- **THEN** the backend invocation carries neither variable
- **AND** it carries `SOPS_HC_VAULT_ALLOWLIST=none`

#### Scenario: The reference does not overstate the Key Vault allowlist

- **WHEN** the environment reference describes `SOPS_AZKV_ALLOWLIST`
- **THEN** it states that the sops release safix is tested against does not read the variable

### Requirement: The packaged command carries the card plugin as a fallback on its search path

The packaged command SHALL append `age-plugin-yubikey` from its own closure to the end of its executable search path, after whatever the operator's search path already holds, so a write to a card's recipient succeeds without the operator installing the plugin and an operator's own plugin is still the one found first.
The packaged command SHALL evaluate on every system the flake declares.

#### Scenario: The plugin is found with nothing else installed

- **WHEN** the packaged command runs with an operator search path that holds no `age-plugin-yubikey`
- **THEN** the search path its children inherit ends with the directory holding the packaged plugin

#### Scenario: The operator's plugin comes first

- **WHEN** the packaged command runs with an operator search path
- **THEN** every operator entry precedes the packaged plugin's directory in the search path its children inherit

### Requirement: keygen names its identity file to standalone tools where their default differs

On macOS, after appending an age identity, `keygen` and `keygen --kind age` SHALL print an `export SOPS_AGE_KEY_FILE=<file>` line naming the file written, unless that file is the one standalone sops reads by default or `SOPS_AGE_KEY_FILE` already names it.
Standalone sops's default on macOS is `$XDG_CONFIG_HOME/sops/age/keys.txt` where `XDG_CONFIG_HOME` is non-empty and `$HOME/Library/Application Support/sops/age/keys.txt` otherwise.
Where safix itself looks for identities SHALL NOT change.

#### Scenario: A macOS identity under the XDG default is named

- **WHEN** `keygen` appends an identity on macOS with `XDG_CONFIG_HOME` and `SOPS_AGE_KEY_FILE` unset
- **THEN** the output includes `export SOPS_AGE_KEY_FILE=` followed by the file it appended to

#### Scenario: Nothing is printed where standalone sops already looks

- **WHEN** `keygen` appends an identity on macOS with `XDG_CONFIG_HOME` set, so the file written is the one standalone sops reads
- **THEN** the output includes no `export SOPS_AGE_KEY_FILE=` line

#### Scenario: Nothing is printed off macOS

- **WHEN** `keygen` appends an identity on Linux
- **THEN** the output includes no `export SOPS_AGE_KEY_FILE=` line

#### Scenario: safix's own discovery is unchanged

- **WHEN** a run on macOS discovers its age identity file
- **THEN** it consults `SOPS_AGE_KEY_FILE`, then `SAFIX_AGE_KEY_FILE`, then `$XDG_CONFIG_HOME/sops/age/keys.txt` falling back to `$HOME/.config`, exactly as on Linux

### Requirement: `keygen --kind age --hybrid` mints a hybrid post-quantum identity

`keygen --kind age --hybrid` SHALL mint one hybrid X25519 + ML-KEM-768 identity through the upstream `age-keygen`, append it to the identity file plain `--kind age` appends to, and print only its public recipient.
Plain `--kind age` SHALL keep minting an X25519 identity.
The help text SHALL state the per-recipient ciphertext cost and the sops and age versions every reader needs.

#### Scenario: A hybrid identity is appended beside an existing one

- **GIVEN** an identity file that already holds an X25519 identity
- **WHEN** `keygen --kind age --hybrid` runs
- **THEN** the file holds the X25519 identity unchanged and one new `AGE-SECRET-KEY-PQ-1…` identity after it
- **AND** the printed recipient begins `age1pq1` and is the one `age-keygen -y` derives from the new identity

#### Scenario: The private half is never printed

- **WHEN** `keygen --kind age --hybrid` runs
- **THEN** neither standard output nor standard error carries the `AGE-SECRET-KEY-PQ-1…` line

#### Scenario: `--show` names the hybrid recipient after a hybrid mint

- **WHEN** `keygen --show` runs after `keygen --kind age --hybrid`
- **THEN** it prints the hybrid recipient, because that identity was appended last

#### Scenario: `--hybrid` outside the age profile is a usage error

- **WHEN** `--hybrid` is given with `--kind pgp`, or without `--kind age`
- **THEN** the command refuses with its usage form and mints nothing

#### Scenario: The cost is stated

- **WHEN** the `keygen` help text is read
- **THEN** it states that a hybrid recipient is about 2,000 characters long and adds about 4.8 KB to every sops file wrapped to it
- **AND** it states that every reader needs sops 3.12.0 or later, or age 1.3.0 or later

### Requirement: `adduser` admits a hybrid recipient by shape

`adduser` SHALL accept `age1pq1` followed by exactly 1952 bech32 characters as a well-formed recipient, beside the X25519, SSH and `pgp:` shapes it already accepts.
It SHALL keep refusing `age1yubikey1…` as a hardware recipient, and SHALL refuse a hybrid-prefixed string of any other length or alphabet as malformed.

#### Scenario: A hybrid recipient is declared

- **WHEN** `adduser` is given a well-formed hybrid recipient
- **THEN** the scaffold records it as the person's recipient and the regenerated policy names it

#### Scenario: A truncated hybrid recipient is refused

- **WHEN** `adduser` is given `age1pq1` followed by fewer or more than 1952 bech32 characters, or by a character outside the bech32 alphabet
- **THEN** it refuses as a malformed recipient and writes nothing

#### Scenario: The refusal names both age shapes

- **WHEN** a malformed recipient is refused
- **THEN** the message describes the X25519 shape and the hybrid shape

### Requirement: check reports a derived value whose dependency changed after it

`safix check` SHALL report a finding for each generator, per holder, when a dependency it declares has an `updated` stamp later than the earliest `updated` stamp among the values that generator writes.
The finding SHALL name the holder, the generator's entry and the dependency, SHALL name `safix generate --regenerate <user> <entry>` as the remedy, and SHALL fail the run.
It SHALL be answered from the stamp records alone.

#### Scenario: A dependency set by hand after the derivation is reported

- **WHEN** a value a generator reads is written by `set`, `edit` or `sync` after that generator last ran
- **THEN** `check` reports the generator's entry as derived from a dependency that has changed since, naming the dependency
- **AND** the remedy is `safix generate --regenerate <user> <entry>` naming the dependent entry, never the dependency
- **AND** `check` exits non-zero
- **AND** no ciphertext is opened and the finding carries no value

#### Scenario: A regeneration cascade leaves nothing to report

- **WHEN** a dependency is regenerated through `generate --regenerate` or `rotate`, which re-run every generator derived from it
- **THEN** no staleness finding exists for any generator in that cascade

#### Scenario: The remedy clears the finding

- **WHEN** the named remedy runs
- **THEN** the finding is gone on the next `check`

#### Scenario: A missing stamp makes no claim

- **WHEN** the dependency or every value the generator writes has no stamp record
- **THEN** no staleness finding exists for that pair

#### Scenario: Equal stamps are not stale

- **WHEN** a dependency's `updated` stamp equals the dependent's, as a cascade completing within one second leaves them
- **THEN** no staleness finding exists for that pair

### Requirement: check judges a raw-age file's SSH recipients by their tags

`safix check` SHALL read each existing raw-age governed file's header, binary or ASCII-armored, without decrypting it, and SHALL compare each SSH stanza's tag against the tags of the SSH recipients the file's declared audience names.
A missing, extra or duplicated SSH stanza SHALL be a failing finding naming `safix fix --yes`.
A header that cannot be read SHALL refuse the run naming the file.

#### Scenario: An extra SSH recipient is reported

- **WHEN** a raw-age file carries an `ssh-ed25519` or `ssh-rsa` stanza whose tag matches no declared SSH recipient of its audience
- **THEN** `check` reports the file's SSH recipients as drifted, listing the stanza as extra
- **AND** names the declared subject holding a key with that tag when exactly one declared key anywhere has it, and the stanza's type and tag otherwise
- **AND** states that re-wrapping is not revocation and names what mints a new value
- **AND** `check` exits non-zero

#### Scenario: A missing SSH recipient is reported

- **WHEN** a declared SSH recipient of the audience has no stanza with its tag in the file
- **THEN** `check` reports that recipient as missing and exits non-zero

#### Scenario: A duplicated SSH stanza is reported

- **WHEN** more stanzas carry one type and tag than the audience declares distinct keys with that type and tag
- **THEN** `check` reports the surplus as duplicated and exits non-zero

#### Scenario: Armored and binary files are read alike

- **WHEN** a raw-age file is ASCII-armored
- **THEN** its header is decoded from the armor and judged exactly as the binary form would be

#### Scenario: Grease stanzas are ignored

- **WHEN** a stanza's type ends in `-grease`
- **THEN** it is neither counted as a recipient nor as unverifiable

#### Scenario: An unreadable header refuses

- **WHEN** a raw-age governed file does not begin with the age v1 header, its armor does not decode, or its header has no closing MAC line
- **THEN** `check` refuses with `safix::recipients_unreadable` naming the file, caused by `safix::age_header_unreadable`

### Requirement: An exact SSH tag match is a note, never a pass

When every stanza of a raw-age file is an SSH stanza and the stanzas match the declared SSH recipients exactly, `safix check` SHALL report a note that the roster matched by 32-bit tag only and that a tag match does not establish which keys the file is wrapped to.
The note SHALL NOT fail the run.

#### Scenario: A matching all-SSH file is a note

- **WHEN** a raw-age file's audience declares only SSH recipients and the file's stanzas match their tags one for one
- **THEN** `check` prints a note naming the file and stating that the match is by a four-byte tag anyone can collide with
- **AND** that note alone does not make `check` exit non-zero

#### Scenario: Any non-SSH recipient keeps the file unverifiable

- **WHEN** a raw-age file carries an X25519, plugin, scrypt or other non-SSH stanza, or its audience declares a non-SSH recipient
- **THEN** `check` reports the file's roster as unverifiable, failing the run as it does today
- **AND** any SSH stanza disagreement in the same file is reported as well, as its own finding

### Requirement: check's exit status follows its failing findings

`safix check` SHALL exit non-zero when at least one failing finding is reported and zero otherwise.
Every finding SHALL fail except one a requirement calls a note, and its `fails` flag SHALL say which it is.
The closing line SHALL count failing findings only.

#### Scenario: Notes alone exit zero

- **WHEN** the only findings are notes
- **THEN** `check` prints them, closes by stating that no drift was found and that the notes above qualify it, and exits zero

#### Scenario: A failing finding beside a note exits non-zero

- **WHEN** a note and a failing finding are both reported
- **THEN** the closing line counts the failing finding and not the note
- **AND** `check` exits non-zero

### Requirement: check reports a raw-age file wrapped to an audience that is no longer declared

When a raw-age file's audience record exists, is in a format this version reads, and records the SHA-256 of the file's current bytes, `safix check` SHALL report a failing finding if the audience digest it records differs from the digest of the audience declared now, naming the file and `safix fix --yes`.
An absent or unreadable record, or one recording other bytes, SHALL produce no finding.

#### Scenario: A narrowed audience over a recorded raw-age file is reported

- **WHEN** `fix --yes` re-wrapped a raw-age file and wrote its record, and a recipient is then removed from the file's declared audience
- **THEN** `check` reports the file as wrapped to an audience that is no longer declared
- **AND** states that re-wrapping is not revocation
- **AND** exits non-zero

#### Scenario: An absent record is not a finding

- **WHEN** a raw-age file has no audience record, as every file written before this change has none
- **THEN** no audience-record finding exists for it

#### Scenario: A record about other bytes is silent

- **WHEN** the file was rewritten after its record, by `set`, `edit`, `generate`, `sync` or a tool outside safix
- **THEN** the record says nothing about the current file and no audience-record finding exists for it

### Requirement: An entry file may be a declaration file

When `--entry` or `SAFIX_ENTRY` names a file whose name ends in `.toml`, the declarations SHALL be that `safix.toml`, resolved without nix, and the global entry file requirement's precedence and repository-root rules SHALL apply to it unchanged; the verbs that edit nix declarations refuse under it as the declaration-file requirements state.
Any other entry file SHALL remain a plain nix file.

#### Scenario: An entry naming a declaration file

- **WHEN** `--entry ./safix.toml` is given
- **THEN** the declarations are that file, resolved without nix, and no `nix` program is invoked
- **AND** the repository root is still the one git reports, and a declaration file that is not at that root is refused with `safix::declaration_not_at_root`

#### Scenario: A nix entry file is unchanged

- **WHEN** `--entry ./entry.nix` is given
- **THEN** every evaluation targets `nix eval --file ./entry.nix <attribute>`, as before

### Requirement: check judges requiredness and presence groups per profile

`check` SHALL report a missing value as failing only for a required placement resting on no fallback, and otherwise as a note saying whether a default covers it.
It SHALL report a presence group as failing when an `at_least_one` group has no member present or an `exactly_one` group has other than one, naming the profile, the group and its members.
With no declaration file, every placement SHALL be required and the report SHALL be what it was before this requirement.

#### Scenario: An optional value is absent

- **WHEN** a declaration sets `default = "redis://localhost"` and no value is stored
- **THEN** `check` reports the entry as valueless and covered by its default, and exits zero for that finding

#### Scenario: Neither member of a group is present

- **WHEN** `PASSWORD` and `TOKEN` share `required = { at_least_one = "auth" }` and neither has a value in profile `production`
- **THEN** `check` fails, naming `production`, `auth`, and both members

#### Scenario: Presence is judged without decrypting

- **WHEN** `check` judges a presence group
- **THEN** it reads which keys each document holds and decrypts no value

### Requirement: An explicitly selected profile narrows the reports

When `--profile` or `SAFIX_PROFILE` selects a profile, `list` and `check` SHALL report only that profile's placements; when neither does, they SHALL report every placement of every profile.

#### Scenario: Checking one environment

- **WHEN** `safix check --profile production` runs
- **THEN** every finding concerns a placement of the `production` profile, and the exit status reflects those findings alone

#### Scenario: Checking everything

- **WHEN** `safix check` runs with no profile selected
- **THEN** it reports findings for every profile's placements

### Requirement: Reporting verbs take --json

`check`, `list`, `audit`, `sync` and `rotate --due --dry-run` SHALL accept `--json` anywhere in their own arguments, and SHALL then write their report as the JSON document the `machine-readable-output` capability defines.
A verb or form that defines no JSON report SHALL refuse `--json` with `safix::usage`; `rotate` without `--dry-run` is such a form.
Without `--json`, each of these verbs SHALL print and exit as it did before this flag existed.

#### Scenario: The flag's position does not matter

- **WHEN** `safix check --json alice` and `safix check alice --json` run over the same tree
- **THEN** both write the same `check/1` document

#### Scenario: A writing verb's outcome is reported

- **WHEN** `safix sync keepassxc --json` converges one mapping and finds a conflict on another
- **THEN** the `sync/1` document lists both mappings with their outcome words, the conflict has `fails` true, and the run exits non-zero as `sync` does

#### Scenario: A minting rotation takes no --json

- **WHEN** `safix rotate --due --json` runs without `--dry-run`
- **THEN** it refuses with `safix::usage` before anything is read, and nothing is minted

#### Scenario: A verb with no report takes no --json

- **WHEN** `safix get --json alice api-token` runs
- **THEN** it refuses with `safix::usage`, writes a `refusal/1` document to standard output, and decrypts nothing

### Requirement: check explains what each entry resolved to

`safix check --explain [<user>]` SHALL print, after the findings, one line per held entry naming its holder and name, whether a value is present, and whether a generator can mint it.
The line SHALL also say whether its definition has drifted, whether it is derived from a dependency written since, whether an earlier value of it is stranded in a file no placement names, and whether its rotation deadline has passed.

#### Scenario: The account matches the findings

- **WHEN** `check --explain` runs over a tree where one entry is valueless and has a generator, and another is past its rotation deadline
- **THEN** the first entry's line reads valueless with a generator available, the second reads present and due
- **AND** the findings above name the same two entries

#### Scenario: A shared entry is explained for every carrier

- **WHEN** a shared entry carried by two people is past its deadline
- **THEN** the report holds one rotation finding, and the account marks the entry due on both carriers' lines

#### Scenario: Explaining changes neither the findings nor the exit status

- **WHEN** `check` and `check --explain` run over the same tree
- **THEN** both print the same findings and exit with the same status

#### Scenario: A stranded earlier value is explained on every carrier

- **WHEN** a file no placement names holds an earlier value of an entry two people carry
- **THEN** the account names that file on both carriers' lines, and `check --json` carries it as the entry's `strandedIn`

### Requirement: check's explanation is derived from its findings and decrypts nothing

The account `check --explain` prints SHALL be derived from the same findings the report prints and from the placements, so the two cannot disagree, and SHALL decrypt nothing.
`--explain` together with `--json` SHALL be refused with `safix::usage`, because the JSON document already carries the same account as its `entries`.

#### Scenario: Explaining needs no identity

- **WHEN** `check --explain` runs over files the operator holds no identity for
- **THEN** every entry's line is printed and no ciphertext is opened

#### Scenario: Both flags together are refused

- **WHEN** `safix check --explain --json` runs
- **THEN** it refuses with `safix::usage` and writes a `refusal/1` document to standard output

### Requirement: rotate --due --dry-run lists what a rotation would mint

`safix rotate --due --dry-run [<user>]` SHALL list every entry past its deadline and, per holder, the generators `rotate --due` would run in the order it would run them.
It SHALL also list the typed entries with the `safix set` each needs.
It SHALL mint, stage, commit and prompt for nothing, SHALL exit zero as `rotate --due` does when nothing fails, and SHALL refuse `--yes` and `--allow-disk-staging` with `safix::usage`.

#### Scenario: The listing is the order a rotation would take

- **WHEN** `rotate --due --dry-run` runs over a tree where a due generated entry has a dependent generator
- **THEN** the listing names both generators in the plan's order
- **AND** a following `rotate --due --yes` runs exactly those generators in that order

#### Scenario: A dry run writes nothing

- **WHEN** `rotate --due --dry-run` runs
- **THEN** no file in the repository changes, no commit is made, and no staging directory is created

### Requirement: `schema` joins the closed subcommand set

`schema` SHALL be a subcommand listed by `safix -h`, named by the unknown-subcommand refusal, and documented in the command reference.
`safix schema` SHALL list the committed schema names, and `safix schema <name>` SHALL print one.

#### Scenario: The verb is enumerated

- **WHEN** `safix -h` is read, or an unknown subcommand is refused
- **THEN** `schema` is among the verbs named

#### Scenario: The verb needs no repository

- **WHEN** `safix schema refusal` runs in a directory that is not a repository and no `nix` is on the path
- **THEN** it prints the committed schema and exits zero

### Requirement: `completions` joins the closed subcommand set and prints a script per shell

The command SHALL accept `completions` followed by exactly one of `bash`, `zsh`, `fish` or `nushell`, and SHALL print that shell's completion script to standard output and exit zero.
Printing a script SHALL evaluate no declarations, run no tool and read no repository.
The verb SHALL appear in the help with its form and one-line meaning, and in the unknown-subcommand refusal.

#### Scenario: The verb is discoverable

- **WHEN** the help enumerates the verbs, or an unrecognised subcommand is refused
- **THEN** `completions` appears among them

#### Scenario: A script is printed anywhere

- **WHEN** `safix completions fish` runs in a directory that is not inside any repository
- **THEN** it prints the fish script and exits zero
- **AND** no `nix`, `git` or `sops` subprocess is started

#### Scenario: A missing or unknown shell is a usage refusal

- **WHEN** `safix completions` is run with no shell, with `powershell`, or with two shells
- **THEN** it is refused with `safix::usage` naming the form `completions bash|zsh|fish|nushell | completions --candidates -- <word>...`

### Requirement: The script asks the command for candidates and inserts nothing else

Each script SHALL obtain every candidate by running `safix completions --candidates --` followed by the words of the line up to the cursor, and SHALL hold no verb, flag or declaration name of its own.
`--candidates` SHALL print one candidate per line for the last word, SHALL exit zero, and SHALL write nothing to standard error, including when it cannot work out the slot, finds no repository, or the declarations fail to evaluate.

#### Scenario: Verbs complete without a repository

- **WHEN** `safix completions --candidates -- safix ro` runs outside any repository
- **THEN** it prints `rotate` and `rotation` and exits zero

#### Scenario: A broken declaration completes nothing, quietly

- **WHEN** an entry slot is completed and the declarations fail to evaluate
- **THEN** the command prints no candidate and nothing on standard error, and exits zero

#### Scenario: A path slot is left to the shell

- **WHEN** the slot is a path, such as `install`'s manifest or `migrate`'s plan
- **THEN** the candidates come from the shell's own file completion, not from the command

### Requirement: Parsing, help and completion read one grammar

Every verb's flags, the kind of each flag's value, and its positional slots SHALL be stated once, in the table the subcommand dispatch already reads.
A verb SHALL recognise a flag only when that table holds it for the verb, and the completion engine SHALL offer exactly the flags and fixed words the table holds.
Checks SHALL fail when a tabled flag is refused as unknown by its verb, when a flag is spelled outside the table, or when the table, a verb's usage form and its help disagree on a flag.

#### Scenario: Flags are offered where they are accepted

- **WHEN** `safix completions --candidates -- safix generate --` runs
- **THEN** it prints `--regenerate`, `--yes` and `--allow-disk-staging` and no other flag

#### Scenario: A flag the parser does not accept turns a check red

- **WHEN** a flag is added to a verb's table entry and not handled by that verb
- **THEN** the check running each tabled flag through the built command fails naming the verb and the flag

#### Scenario: A flag spelled outside the table turns a check red

- **WHEN** a verb's argument loop matches a flag spelling that is not in the table
- **THEN** a check fails naming the spelling

#### Scenario: Refusals are unchanged

- **WHEN** any existing verb is given an argument list it refused before this change
- **THEN** it refuses with the same code, the same text and the same exit status

#### Scenario: A refused-by-name spelling is never offered

- **WHEN** the flags of `enroll` are completed
- **THEN** none of the OTP spellings `enroll` refuses by name is offered

### Requirement: Names complete from the declarations, never from values

A positional or flag value that names a user, an entry, a bridge target, a mapping, a rotation policy, a machine, a group, a subject, a profile or a scope SHALL complete with the names the declarations hold for that slot, resolved by the same rules the verb applies when the line is run, including the global entry file and the lone-argument rule.
No candidate SHALL be derived from a value.

#### Scenario: A user's entries follow the user

- **WHEN** `safix completions --candidates -- safix get alice ''` runs against declarations in which alice holds `api-token` and `db-password` and bob holds `smtp`
- **THEN** it prints `api-token` and `db-password` and not `smtp`

#### Scenario: A lone slot offers users and the default user's entries

- **WHEN** the first positional of `get` is completed and the login name is a declared user
- **THEN** the candidates are every declared user and every entry the login user holds

#### Scenario: Mapping names follow the target

- **WHEN** the slot after `sync clan` is completed
- **THEN** the candidates are the clan mapping identifiers and no other target's

#### Scenario: Profiles and scopes come from the declaration file

- **WHEN** the value of `--profile`, or of `run --scope`, is completed in a project whose `safix.toml` declares profiles and scopes
- **THEN** the candidates are the declared profile names, or scope names, respectively

#### Scenario: The entry file is honoured

- **WHEN** the line being completed begins `safix --entry ./entry.nix get`
- **THEN** names come from evaluating `./entry.nix`, as `get` would

### Requirement: A Tab evaluates only what pressing Enter would

Completion SHALL evaluate declarations only for a name slot of a verb that evaluates the same declarations when run, against the same target, with standard input closed and standard error discarded.
Verbs, flags and fixed words SHALL complete without any evaluation.

#### Scenario: Verbs complete without evaluating

- **WHEN** the verb or a flag is completed inside a repository whose flake would take seconds to evaluate
- **THEN** no `nix` subprocess is started

#### Scenario: An evaluation cannot read the keyboard

- **WHEN** completion evaluates declarations
- **THEN** the evaluation's standard input is not the terminal

### Requirement: A cached name is used only while its source is unchanged

Names obtained by evaluation SHALL be cached, and a cache SHALL be used only while its key matches the evaluation target, the command version and the state of the tracked tree.
A cache filled from an entry file SHALL also expire after a fixed time.
Names read from a declaration file without evaluation SHALL NOT be cached.

#### Scenario: A second Tab evaluates nothing

- **WHEN** an entry slot is completed twice with no change to the repository in between
- **THEN** the second completion starts no `nix` subprocess and prints the same candidates

#### Scenario: An edit to the declarations is seen on the next Tab

- **WHEN** a tracked declaration file is edited between two completions
- **THEN** the second completion evaluates again and offers the edited names

### Requirement: The name cache is the caller's alone and never inside the repository

The cache SHALL live in a per-user cache directory created owner-only, with files only the owner can read, and SHALL NOT be written inside the repository or the vault.
A cache SHALL be read or written only when owned by the caller with no group or other permission.
`SAFIX_COMPLETION_CACHE=off` SHALL disable reading and writing it.

#### Scenario: The cache is private

- **WHEN** completion writes its cache
- **THEN** the directory is mode `0700`, the file is mode `0600`, both are owned by the caller, and the file's name does not contain the repository path or any declared name

#### Scenario: A cache inside the repository is never written

- **WHEN** `XDG_CACHE_HOME` names a directory inside the repository
- **THEN** completion writes nothing there and the repository's status is unchanged

#### Scenario: A cache someone else could write is ignored

- **WHEN** the cache file grants write permission to group or other, or belongs to another user
- **THEN** its names are not offered and it is not rewritten

#### Scenario: The cache can be switched off

- **WHEN** `SAFIX_COMPLETION_CACHE=off` is set
- **THEN** completion reads and writes no cache file and evaluates on each name completion

### Requirement: No declared name can become shell syntax

Every candidate drawn from the declarations or the cache SHALL match `[A-Za-z0-9_][A-Za-z0-9_.@+-]*`, and a name that does not SHALL NOT be offered.
The scripts SHALL insert candidates without evaluating, globbing or word-splitting them.

#### Scenario: A hostile mapping name is not offered and runs nothing

- **WHEN** a repository declares bridge mappings named `$(touch pwned)`, `` `id` ``, `a;b`, `*` and one containing a newline, and the mapping slot is completed in each of bash, zsh, fish and nushell
- **THEN** none of those names is offered, no file named `pwned` exists afterwards, and the well-formed mapping names declared beside them are offered

#### Scenario: A planted cache cannot inject

- **WHEN** a cache file with a matching key and correct permissions holds a hostile name
- **THEN** that name is not offered

#### Scenario: A hostile name in a declaration file is not offered

- **WHEN** a `safix.toml` declares a profile, scope or secret whose name contains shell syntax
- **THEN** no completion offers that name

### Requirement: The package installs the completion scripts

The packaged command SHALL install the bash, zsh, fish and nushell scripts into the standard vendor completion directories, each identical to what `safix completions <shell>` prints.

#### Scenario: The scripts are where shells look

- **WHEN** the package output is inspected
- **THEN** it contains `share/bash-completion/completions/safix.bash`, `share/zsh/site-functions/_safix`, `share/fish/vendor_completions.d/safix.fish` and `share/nushell/vendor/autoload/safix.nu`
- **AND** each equals the output of `safix completions` for its shell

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

### Requirement: `log` joins the closed subcommand set and `audit` keeps its meaning

The command SHALL accept `log`, listed in its help with one line, which prints the access log and changes nothing.
`audit` SHALL keep its existing meaning, the comparison of declared bridge mappings, and its help SHALL name `log` as the reader of the access log.

#### Scenario: The verb is discoverable

- **WHEN** the help enumerates the verbs, or an unknown subcommand is refused
- **THEN** `log` appears with its form and one-line meaning, among the read verbs

#### Scenario: `audit` is unchanged

- **WHEN** `safix audit` runs
- **THEN** its behaviour, output and exit status are those it had before this change
- **AND** its help states that the access log is read with `safix log`

### Requirement: `log` prints the access log, filtered, and never a value

`safix log [--name <name>] [--verb <verb>] [-n <count>] [--json]` SHALL print records oldest first across both generations, one aligned line each in prose, or the stored JSON lines unchanged with `--json`; the entry filter is `--name` because `--entry` is the global option that selects a declaration entrypoint.
It SHALL read the path the user config names and SHALL write no record of its own.

#### Scenario: The last records

- **WHEN** `safix log -n 5` runs
- **THEN** the five newest records are printed oldest first, each showing time, verb, mode, holder, entry, outcome, agent and reason

#### Scenario: Filters combine

- **WHEN** `safix log --entry api-token --verb get` runs
- **THEN** only records whose entry is `api-token` and whose verb is `get` are printed

#### Scenario: Raw lines for a program

- **WHEN** `safix log --json` runs
- **THEN** each stored line is printed byte for byte, so `jq` reads what safix wrote

#### Scenario: A reason is printed inertly

- **WHEN** a record's reason or entry name contains a character a terminal would interpret
- **THEN** the prose rendering shows it as a visible placeholder, as the picker's preview does

#### Scenario: No log yet

- **WHEN** no log file exists
- **THEN** `log` prints that nothing has been recorded, names the path it looked at, and exits zero

#### Scenario: A line that is not a record

- **WHEN** a line in the log does not parse as a record of a version this release reads
- **THEN** it is reported by line number as unreadable, the remaining records are still printed, and the exit status is non-zero

### Requirement: `get`, `view` and `edit` accept `--reason` before their positional arguments

`get`, `view` and `edit` SHALL accept `--reason <text>` among their options, and their help and usage forms SHALL show it.
A `--reason` with no following value SHALL be refused as an option needing a value.

#### Scenario: The usage forms

- **WHEN** the help for `get`, `view` and `edit` is read
- **THEN** the forms are `get [--no-fallback] [--reason <text>] [<user>] <name>`, `view [--no-preview] [--reason <text>] [<user>] [<name>]` and `edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] <name>`
- **AND** each help names `SAFIX_REASON`, the access log, and `safix log`

#### Scenario: get's output is unchanged

- **WHEN** `safix get --reason "deploy" alice api-token` runs with the log enabled
- **THEN** standard output carries exactly the value bytes it carried before this change, and nothing about the record is written to standard output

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

### Requirement: `provider` joins the closed subcommand set

The command SHALL accept `provider` as a subcommand.
Bare `provider` SHALL be the secretspec provider endpoint; `provider register`, `provider allow <directory>` and `provider revoke <directory>` SHALL be its operator subcommands, and any other word after `provider` SHALL be refused naming the three.

#### Scenario: The verb is discoverable

- **WHEN** the help enumerates the verbs
- **THEN** `provider` appears with its forms and one-line meanings

#### Scenario: An unknown provider subcommand

- **WHEN** `safix provider list` runs
- **THEN** the command fails naming `register`, `allow` and `revoke`

### Requirement: The endpoint refuses a terminal

Bare `safix provider` SHALL refuse with `safix::provider_on_terminal` when its standard input or its standard output is a terminal, stating that secretspec runs it and naming `safix provider register`.

#### Scenario: A person types the verb

- **WHEN** `safix provider` runs with a terminal on standard input
- **THEN** it exits non-zero with `safix::provider_on_terminal`
- **AND** it reads nothing from standard input

#### Scenario: Standard output is a terminal

- **WHEN** `safix provider` runs with a pipe on standard input and a terminal on standard output
- **THEN** it exits non-zero with `safix::provider_on_terminal`
- **AND** it writes no frame

### Requirement: `provider register` writes the user claim and refuses to replace another

`safix provider register` SHALL write the user claim naming the path it was invoked through and the environment list the endpoint reads, and SHALL refuse with `safix::provider_claim_conflict`, changing nothing, when a claim naming a different executable or environment exists.

#### Scenario: Registering twice

- **WHEN** `safix provider register` runs twice through the same path
- **THEN** both runs succeed and the claim is unchanged by the second

#### Scenario: A claim for another executable

- **WHEN** the user claim names `/opt/other/bin/safix` and `safix provider register` runs through another path
- **THEN** it fails with `safix::provider_claim_conflict`
- **AND** the existing claim is byte-identical

### Requirement: `provider allow` and `revoke` edit the user's provider roots

`safix provider allow <directory>` SHALL add the canonical root of the repository containing the directory to the user's provider-roots file, and `revoke` SHALL remove it; each SHALL rewrite the file atomically and refuse with `safix::provider_roots_unsafe` when the file or its directory is unsafe.

#### Scenario: Allowing from a subdirectory

- **WHEN** `safix provider allow ./src` runs inside the repository rooted at `/home/alice/app`
- **THEN** the provider-roots file lists `/home/alice/app` exactly once

#### Scenario: An unsafe roots file

- **WHEN** the provider-roots file is world-writable and `safix provider allow .` runs
- **THEN** it fails with `safix::provider_roots_unsafe`
- **AND** the file is unchanged

### Requirement: An interrupted run ends with the signal's own status

A run that receives `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` SHALL sweep its scratch registry and exit 130, 143, 129 or 131 respectively.
Where the run's own thread ends in a refusal after such a signal was received, the run SHALL exit with that signal's status and SHALL NOT report the refusal.

#### Scenario: A keyboard interrupt while sops creates the file

- **WHEN** the interrupt key is pressed while `set` waits on sops to create a file that does not exist yet, so sops dies of the same signal
- **THEN** the run exits 130
- **AND** it does not report that sops could not create the file
- **AND** no candidate document, no created directory and no commit remain

### Requirement: A signal received during a subprocess stops the write after it

The status of an interrupting signal SHALL be recorded inside the signal handler, at delivery.
A run that receives such a signal while it waits on a subprocess SHALL see it at the check it makes once that subprocess has been waited on, before it renames, commits or records anything.
A signal the run forwards to a `safix run` child SHALL NOT be read as the run's own.

#### Scenario: A signal to the run alone while sops finishes encrypting

- **WHEN** the run alone receives `SIGINT` while `set` waits on sops to encrypt the candidate, and sops then finishes successfully at once
- **THEN** the run exits 130
- **AND** the file it was writing and its value are unchanged

#### Scenario: A signal forwarded to a delivery child

- **WHEN** `safix run` forwards a `SIGTERM` to the command it is running
- **THEN** the signal is cleared from the run's own record
- **AND** no later check of the run reads it as an interruption of the run

### Requirement: check reports an encrypted file no placement names

`check` SHALL report, as the failing finding `safix::check::stranded_value`, every file under the encrypted root, and under a vault the declaration-root tree a migration empties, that a ciphertext format claims and no placement names.
The finding SHALL name the file, what it holds, and every reader its metadata names who is outside the current audience of something it holds: a declared subject by name, any other by key.
Nothing SHALL be decrypted.

#### Scenario: A narrowed shared entry strands its old file

- **WHEN** an entry alice and bob held in a file holding nothing else is narrowed to alice, under a flake or under `safix.toml`
- **THEN** `check` exits non-zero with one `safix::check::stranded_value` finding naming the old file, the entry, and bob as able to open it outside the entry's current audience

#### Scenario: A removed user is named by their key

- **WHEN** the user who could open the old file is removed from the declarations altogether
- **THEN** the finding lists that user's key among the readers answering to no declared subject

#### Scenario: A file no entry answers to has everyone beyond

- **WHEN** a stranded file holds a key no declared entry answers to, or is plaintext with no recipient metadata
- **THEN** everyone its metadata names is listed beyond the audience, and plaintext is listed as carrying no recipient metadata

### Requirement: A stranded file's remedy is honest and fix leaves the file alone

The remedy for a stranded file SHALL state that removing it keeps later checkouts from carrying it and does not take it out of git history.
It SHALL name `safix set` or `safix generate --regenerate` for each declared entry the file holds an earlier value of, before `git rm` of the file.
`fix` SHALL neither re-wrap nor remove such a file, whether or not its value matches the one now placed.

#### Scenario: The remedy mints first and removes second

- **WHEN** `check` reports a stranded file holding an earlier value of alice's entry that bob can open
- **THEN** its remedy names `safix set alice <entry>`, states that git history still holds the file, and names `git rm -- <file>`

#### Scenario: An old file is reported and left in place whatever its value

- **WHEN** the entry's new file holds a different value from the old file, or the identical one
- **THEN** `check` reports the old file the same way
- **AND** `fix --yes` leaves its bytes unchanged

### Requirement: Files the layout puts outside placements are not stranded

`check` SHALL NOT report as stranded anything under the plaintext-output and generator-record roots, a file named through `extraGovernedFiles`, the vault's own files outside its ciphertext bucket, a readable twin a vault migration has not moved yet, a name no ciphertext format claims, a symbolic link, or anything under `.git`.

#### Scenario: Files the layout places outside placements are left alone

- **WHEN** the tree holds the files placements name, a file named through `extraGovernedFiles`, records and public outputs, the policy, a note and a `.gitkeep` beside the ciphertext, a symbolic link, a `.git` directory, and, under a vault, the vault's own files and a readable twin awaiting relocation
- **THEN** no `safix::check::stranded_value` finding is reported for any of them

### Requirement: A storage root behind a link or inside .git is reported and not walked

Before any read under a storage root, `check` SHALL examine the components of each root, and of each directory a placement names a file in, without following any link.
When a component is a symbolic link or is named `.git`, `check` SHALL report the failing finding `safix::check::storage_root_unwalkable` naming it, SHALL read no stored value, and SHALL NOT refuse over a file beyond it.

#### Scenario: A linked or .git storage root is reported and not followed

- **WHEN** the storage root, or an ancestor of it, is a symbolic link to a directory outside the repository holding unreadable bytes at a declared placement, or a placement names a file inside `.git`
- **THEN** `check` exits non-zero with a `safix::check::storage_root_unwalkable` finding naming the offending component
- **AND** it refuses nothing, reads nothing beyond that component, and reports no stranded file from outside the repository

### Requirement: No verb reads or writes a stored path through a link or inside .git

Every path safix reads or writes under the repository root or the vault root SHALL be walked from that root without following a symbolic link.
The walk SHALL refuse with `safix::storage_path_unwalkable`, naming the root, the path and the component, when an existing component is a symbolic link, the last one included, or when any component is named `.git` or is empty, `.` or `..`.
A component that does not exist yet SHALL pass, and the names below it SHALL still be judged.

#### Scenario: A read through a link is refused

- **WHEN** a decryptable document for the entry lies beyond a linked ancestor or a linked root, and `get` or `run` asks for the entry
- **THEN** the run exits non-zero with `safix::storage_path_unwalkable`, prints no value, and starts no command

#### Scenario: A placement inside .git is refused

- **WHEN** an entry is placed at `.git/safix/secrets.yaml`
- **THEN** `set`, `generate`, `fix`, `import`, `get` and `run` for it exit non-zero with `safix::storage_path_unwalkable`, and nothing under `.git` changes

#### Scenario: A vault's storage behind a link is refused

- **WHEN** a vault is declared and the vault's `secrets` or `secrets/safix` is a link out of it, or an entry is placed inside the vault's `.git`
- **THEN** `set` and `get` for the entry refuse with `safix::storage_path_unwalkable` and leave the vault and the outside directory unchanged

#### Scenario: A repository without links is unaffected

- **WHEN** every component on the way to every stored path is a plain directory or file
- **THEN** every verb behaves as before

### Requirement: A writer refuses before anything is minted, encrypted or written

A verb that writes SHALL walk every path the declarations name under either root, and the recipient policy, before any subprocess runs and before any staging root is created.

#### Scenario: A write through a linked ancestor is refused before anything is written

- **WHEN** `secrets` is a symbolic link to a directory outside the repository and `set`, `generate`, `fix` or `import` is run for an entry stored under it
- **THEN** the run exits non-zero with `safix::storage_path_unwalkable`, the directory outside the repository is byte for byte as it was, no staging root and no write candidate remains, and no value appears in the output

#### Scenario: A linked storage root is refused

- **WHEN** `secrets/safix`, the encrypted root itself, is such a link
- **THEN** the same verbs refuse the same way and leave the outside directory unchanged

### Requirement: check reports what the other verbs refuse, and a linked declaration file is not read

`check` SHALL report the paths the other verbs refuse as `safix::check::storage_root_unwalkable` rather than refuse, using the same walk.
A `safix.toml` at the repository root that is a symbolic link SHALL be refused with `safix::storage_path_unwalkable` before it is read.

#### Scenario: check reports a linked root

- **WHEN** `secrets/safix` is a symbolic link out of the repository and `check` runs
- **THEN** it fails with a `safix::check::storage_root_unwalkable` finding naming `secrets/safix`, refuses nothing, and reads nothing beyond the link

#### Scenario: A linked declaration file is not read

- **WHEN** `safix.toml` at the repository root is a symbolic link to a file outside the repository
- **THEN** any verb refuses with `safix::storage_path_unwalkable` and nothing the outside file holds appears in the output

### Requirement: A completion's evaluation can be bounded, and nushell's is

`--candidates` SHALL read `SAFIX_COMPLETION_DEADLINE` as a whole number of seconds above zero; with it set, an evaluation still running that long after the run began SHALL be killed and the names it was to yield SHALL NOT be offered or cached. Any other value SHALL set no deadline. The evaluation SHALL stay in the caller's process group. The nushell script SHALL set the variable, to ten unless the operator set it.

#### Scenario: nushell gives the line back from a slow evaluation

- **WHEN** a Tab in an interactive nushell starts an evaluation that would run for a minute, and Ctrl-C is typed
- **THEN** the evaluation has ended within ten seconds of starting, give or take a loaded machine
- **AND** within two seconds after it ended, the next line typed runs

#### Scenario: The deadline kills the evaluation

- **WHEN** an evaluation is still running at its deadline
- **THEN** that process is no longer running when the evaluation returns
- **AND** the evaluation fails as timed out

#### Scenario: Other shells are unbounded and still interruptible

- **WHEN** a Tab in bash or zsh starts a slow evaluation and Ctrl-C is typed, with `SAFIX_COMPLETION_DEADLINE` unset
- **THEN** the interrupt ends the evaluation and the line is the operator's again

### Requirement: The repository root is one resolved naming, and one named through a link is refused

The repository root SHALL be the path git reports, which is resolved.
A root named by `SAFIX_REPO_ROOT` SHALL be refused with `safix::storage_path_unwalkable` when any component of it is a symbolic link, naming the root as given, the link, and the path it resolves to, and SHALL otherwise be taken in its canonical form.
A `storage_path_unwalkable` refusal SHALL never name an empty component, and SHALL name a path that is absolute or empty, or holds an empty component, whole.

#### Scenario: A repository root named through a link is refused

- **WHEN** `SAFIX_REPO_ROOT` names the repository through a symbolic link, as `/tmp/x` does on macOS where git reports `/private/tmp/x`
- **THEN** `list`, `get`, `set`, `import --declare` and `check` exit non-zero with `safix::storage_path_unwalkable`, naming the root as given and the path it resolves to, and telling the operator to set `SAFIX_REPO_ROOT` to that path
- **AND** the working tree, the commit history and the declarations are unchanged

#### Scenario: A working directory named through a link uses the resolved root

- **WHEN** `SAFIX_REPO_ROOT` is unset and the working directory is a symbolic link to a repository's root
- **THEN** `set`, `list`, `get` and `init` behave as they do from the resolved path, and what they write lands in the repository

#### Scenario: A path that is not relative is named whole

- **WHEN** a path the walk is handed is absolute, or holds an empty component
- **THEN** the refusal says the whole path is not a relative path of plain names, and names no component to replace

### Requirement: A closed output stream ends the run like an interruption

A run whose write to standard output or standard error fails SHALL stop at that write, sweep its scratch registry, and exit 141 when the reader closed the pipe, or 1 for any other failure. It SHALL NOT panic, and SHALL NOT go on to change the repository after the failed write.

#### Scenario: A listing nobody reads

- **WHEN** `safix list alice` writes to a pipe whose reader has exited
- **THEN** the run exits 141
- **AND** standard error is empty

#### Scenario: An import nobody reads

- **WHEN** `safix import .env --delete-source --yes` writes both streams to a pipe whose reader has exited
- **THEN** the run exits 141 before importing anything
- **AND** `.env` still exists and no commit was made

### Requirement: A run that may ask for a hidden value holds echo off from its start

`set`, `set --missing`, `generate`, `rotate`, `enroll`, and `sync` and `audit` over a target that may ask for a password, SHALL turn the controlling terminal's echo off before anything slow when standard input is a terminal, and SHALL keep it off until the run ends.
Line editing and the signal keys SHALL stay as the operator had them.

#### Scenario: Keys typed while the run evaluates are not shown

- **WHEN** a key is typed at any of those verbs while it evaluates its declarations
- **THEN** the key does not appear on the terminal
- **AND** it is not read as the answer to the prompt that follows

#### Scenario: Every exit path restores the terminal

- **WHEN** the run ends by finishing, by a refusal, by a panic, by `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`, or by its output closing
- **THEN** the terminal's attributes are those it had when the run started

### Requirement: A visible question shows its answer and reads only what follows it

A yes/no confirmation, a `line` prompt and a `multiline` prompt SHALL have the operator's echo for exactly as long as they read, with the held state restored after.
Every question and every first prompt of a value SHALL discard what was typed before it appeared.

#### Scenario: An early return does not answer a confirmation

- **WHEN** a `y` and a return are typed while `generate --regenerate` or `adduser` is still evaluating
- **THEN** the confirmation waits for a key typed after it appeared
- **AND** a return typed then declines

### Requirement: A child reading the terminal gets it as the operator had it

A child the library starts with the terminal as its standard input SHALL run with the operator's terminal attributes, and the held state SHALL be restored once it exits.
A child that sets the terminal modes it needs for its own reads SHALL run under the held state.

#### Scenario: The enrollment hook sees echo

- **WHEN** `enroll` runs its `enrollHook` while holding echo off
- **THEN** the hook reads a terminal with echo on
- **AND** the terminal is held again after it, and restored at the end of the run

### Requirement: Generated files no declaration names are reported and removed on confirmation

`check` SHALL report every file under the plaintext-output root or the generator-records root that no placement names, as `safix::check::generated_orphan`.
`safix prune` SHALL remove exactly those files after listing them and asking once, and SHALL commit the removal of the tracked ones as one commit.
`prune` SHALL NOT remove a ciphertext document.

#### Scenario: A removed declaration's records are reported

- **WHEN** a generated entry is removed from the declarations
- **THEN** `check` reports its definition and stamp records as `safix::check::generated_orphan`

#### Scenario: prune removes only those files

- **WHEN** `safix prune --yes` runs
- **THEN** the reported files are removed in one commit
- **AND** every file a remaining declaration names is unchanged

#### Scenario: prune with nobody answering is declined

- **WHEN** `safix prune` runs without `--yes` and its standard input ends before an answer
- **THEN** the run is refused with `safix::prune_declined` and nothing is removed

### Requirement: Declared text is shown inert

What safix writes to standard error, and a description `list` prints, SHALL carry no control character but a line feed and a tab and no mark that reorders text; each SHALL be written as `\u{…}`.
A declared description SHALL be shown on one line.

#### Scenario: An escape sequence in a description

- **WHEN** an entry a run asks for is described with an escape sequence that clears the line
- **THEN** the question shows the sequence spelled out, and the terminal acts on none of it

### Requirement: A listing evaluates no contract it does not need

Under a flake, `list` with neither `--json` nor a selected profile SHALL NOT evaluate the contract, and SHALL NOT name the entries declared `stored = false`.

#### Scenario: A contract that does not evaluate

- **WHEN** `flake.safix.lib.contract` fails to evaluate and `safix list` runs without `--json`
- **THEN** it prints the person's entries and exits 0

### Requirement: The command says what a pending machine cannot read

`safix check` SHALL report each machine declared pending as `safix::check::machine_pending`, in prose and in its JSON document, listing every file whose audience names it, and SHALL exit non-zero while one stands.
A write that lands in such a file SHALL succeed and SHALL name the machine and say that `safix fix` admits it once its recipient is declared.

#### Scenario: A value set before enrolment

- **WHEN** `safix set alice api-token` writes a file shared with the pending machine web
- **THEN** the value is encrypted to alice, and the run says that web cannot read it yet
- **AND** `safix check` reports web and the file, and exits 1

#### Scenario: The machine is enrolled

- **WHEN** web's recipient is declared, `pending` is removed and `safix fix` runs
- **THEN** web's identity opens the file, the value is unchanged, and `check` no longer reports web

### Requirement: A public output is read from its plaintext file

`safix get` and `safix view` SHALL print a public output's bytes from the plaintext file its placement names, at the vault root when a vault is declared, and SHALL record the access as they do for a secret.

#### Scenario: A minted public output

- **WHEN** a generator has written a public output and `safix get` names it
- **THEN** standard output is the file's bytes, the same `safix run` delivers

#### Scenario: One that was never minted

- **WHEN** its plaintext file is absent or empty
- **THEN** the run refuses with `safix::no_value_yet`, naming that file and `safix generate`

### Requirement: check lists the entries that rest on a fallback

`check` SHALL report an entry that holds no value and declares `fallback` as a note, `safix::check::rests_on_fallback`, in place of a missing value.
The finding SHALL name its stores in order and the `safix sync` command that stores it from each, and SHALL say that no profile installs it.
`check` SHALL ask no store, and SHALL NOT report a presence group that has no member present and one resting on a fallback.

#### Scenario: An entry rests on a fallback

- **WHEN** a required entry declaring `fallback = ["openbao"]` holds no value
- **THEN** `check` lists it as resting on openbao, starts no store client, and exits zero for that finding

### Requirement: Identify unmerged storage

`check` and commands reading a governed document SHALL identify its unmerged index state and point to `safix merge` before attempting to interpret the working file.

#### Scenario: No visible conflict markers

- **WHEN** a failed driver leaves the current ciphertext intact but Git records conflicting stages
- **THEN** checking or reading the file reports an unresolved merge and names the path

### Requirement: First-use guidance

Help SHALL lead with five everyday commands and an example before the remaining commands grouped by purpose.
A bare invocation SHALL give one next step on standard error and exit 1 without evaluating declarations or opening a secret.

#### Scenario: Choosing the next step

- **WHEN** a person runs safix without arguments
- **THEN** an empty directory gets a project setup step, a project with no discovered identity gets key guidance, and a configured project gets a read-only starting command

#### Scenario: Missing creation policy

- **WHEN** set needs a new SOPS document and its project has no creation policy
- **THEN** it refuses with safix::no_creation_rule and directs the user to safix fix before asking for the value
- **AND** a parent directory's policy cannot supply recipients

#### Scenario: Experimental target

- **WHEN** a person reads sync help
- **THEN** each target not exercised against its actual service or local tool is marked experimental without changing normal or JSON output
