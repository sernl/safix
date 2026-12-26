# secret-migration Specification

## Purpose

Move secrets between supported encrypted containers and recipient kinds without losing bytes, deployment metadata or the original recovery path.

## Requirements

### Requirement: Migration verifies every destination before publication

Migration SHALL encrypt to explicitly named recipients, decrypt through explicitly named target identities and compare the recovered bytes with the source. Ambient identities SHALL NOT satisfy independent verification. Sources SHALL always be retained. A verification failure SHALL publish no new ciphertext or deployment artifacts.

#### Scenario: Binary migration and reverse migration
- **WHEN** a value containing NUL, invalid UTF-8 and a trailing newline migrates between raw age and SOPS binary, then back
- **THEN** each verified destination contains exactly the source bytes
- **AND** every source remains available

#### Scenario: The target cannot decrypt
- **WHEN** target verification uses an identity outside the destination audience
- **THEN** migration refuses before publication even if an ambient source identity could decrypt it

#### Scenario: A later candidate fails verification
- **WHEN** an earlier candidate verifies but a later candidate cannot be decrypted by its target identity
- **THEN** no candidate, declaration or receipt is published
- **AND** all source ciphertext remains unchanged

### Requirement: Migration refuses an existing destination or an alias of a source

Existing destinations and aliases of sources SHALL be refused, except a destination the migration's own journal proves it published in an earlier interrupted run of the same plan.

#### Scenario: An existing destination is never overwritten
- **WHEN** a plan names a destination that already exists and no journal of that plan records publishing it
- **THEN** migration refuses, stating that the output already exists and overwriting is forbidden
- **AND** the existing file is left as it was
- **AND** a destination that resolves to a source, an identity file or the plan itself is refused as an alias of it

### Requirement: Migration rolls back what a failed publication created

Recoverable publication errors, including an interrupting signal delivered between steps, SHALL roll back outputs created by that run. Publication across multiple filesystem paths is not atomic: an interruption during a step MAY leave a subset of already verified outputs, and the journal SHALL make that subset recoverable on the next run of the same plan.

#### Scenario: A signal between steps rolls back
- **WHEN** the process receives an interrupting signal after some outputs are published and before the run completes
- **THEN** the outputs that run published are removed, the staging directories are removed, the journal is removed
- **AND** the run exits with the interruption's own status rather than reporting success or a verification failure

### Requirement: Migration preserves deployment declarations

A successful migration SHALL publish usable declarations for the chosen safix, sops-nix or agenix consumer and a value-free receipt preserving source and destination mappings, paths, modes, owners, groups and requested lifecycle hooks. A declaration is usable when it evaluates under every consumer release at or above the minimum the migration documentation states for that target.

#### Scenario: Custom installation contract survives conversion
- **WHEN** a secret with a custom path, mode and supported service hook is migrated
- **THEN** the generated consumer declaration retains those settings
- **AND** the receipt contains no plaintext or low-entropy plaintext digest

#### Scenario: The minimum consumer version is stated where the targets are documented
- **WHEN** the documentation of the migration's deployment targets is read
- **THEN** it states the minimum agenix release the agenix target's declarations are written for
- **AND** it states the minimum sops-nix revision a JSON destination with a nested key needs

### Requirement: Generated declarations copy ciphertext and nothing else into the Nix store

Generated declarations SHALL copy ciphertext into the Nix store when their consumer requires store paths, without copying plaintext or identities.

#### Scenario: A declaration names its ciphertext as a store copy
- **WHEN** a migration's generated declarations are read
- **THEN** each entry names its published destination ciphertext through `builtins.path`, so evaluating the declaration copies that ciphertext into the Nix store
- **AND** no declaration names a source, an identity file or a value

### Requirement: A target that cannot express a requested semantic is refused before publication

A target that cannot express a requested semantic SHALL be refused before publication rather than silently dropping that semantic. The agenix target SHALL refuse restart and reload units, templates, and any destination other than a whole raw-age document; the sops-nix target SHALL refuse raw-age destinations. A refusal about one entry or template SHALL begin with its name.

#### Scenario: A hook the target cannot carry is refused
- **WHEN** a migration to the agenix target requests a restart unit for an entry
- **THEN** migration refuses, naming that entry and stating that agenix deployment does not support restart or reload units
- **AND** no destination, declaration, receipt or journal is published

#### Scenario: A template or destination the target cannot carry is refused
- **WHEN** a plan targeting agenix names a template, or a destination that is not a whole raw-age document, or a plan targeting sops-nix names a raw-age destination
- **THEN** migration refuses before publication, naming the template or entry and what the target cannot carry

### Requirement: An early-user request is refused only where its ownership or mode cannot be honoured

Every target SHALL refuse an early-user entry that is not root-owned, and a template that is early-user or references an early-user or unknown secret. The safix target SHALL also refuse an early-user entry whose mode is not owner-only. A root-owned early-user entry is otherwise carried by every target, the agenix target as "The agenix target carries a root-owned early-user entry as an ordinary entry" states.

#### Scenario: Early-user ownership is checked for every target
- **WHEN** a plan carries an entry with `neededForUsers: true` whose owner, group, uid or gid is not root
- **THEN** migration refuses before publication, stating that early-user secrets must be root-owned, whichever target the plan names
- **AND** a plan targeting safix whose early-user entry has a mode that is not owner-only is refused, stating that safix early-user secrets require owner-only permissions

#### Scenario: A root-owned early-user entry is carried
- **WHEN** a plan carries a root-owned entry with `neededForUsers: true` and a mode of `0400`
- **THEN** migration to sops-nix or safix declares the entry with `neededForUsers = true`
- **AND** migration to agenix declares it without that field and records the request in the receipt

### Requirement: An interrupted migration is journaled and resumable

Before publishing its first output, a migration SHALL write a journal beside its receipt naming the plan by a digest of the plan's content and recording each output as it is published: the output's path, its file identity and a digest of its bytes. A journal naming a different plan SHALL refuse, naming both plan paths. The journal SHALL carry no plaintext and no digest of plaintext.

#### Scenario: A journal from another plan is not resumed
- **WHEN** the journal beside the receipt path was written by a plan with a different digest
- **THEN** the run refuses, naming the journal's plan and the requested plan
- **AND** nothing is published or removed

### Requirement: Rerunning a journaled plan resumes it

Rerunning the same plan while its journal exists SHALL resume: every recorded output that still matches its record SHALL be re-verified against the source through the target identities and kept; every output not yet published SHALL be published; the journal SHALL be removed only after the receipt is published.

#### Scenario: A rerun finishes what the crash left
- **WHEN** a migration was killed after publishing some ciphertext outputs and the same plan is run again
- **THEN** the kept outputs are re-verified, the remaining outputs, declarations and receipt are published
- **AND** no source is modified and the journal no longer exists afterwards

#### Scenario: A completed migration leaves no journal
- **WHEN** a migration completes without interruption
- **THEN** no journal exists beside the receipt
- **AND** a rerun of the same plan refuses the existing outputs exactly as before

### Requirement: A resumed migration refuses a changed output and publishes a missing one

A recorded output that no longer matches its record SHALL refuse, naming the path, and SHALL NOT be removed or overwritten. A record whose path holds nothing SHALL be published rather than refused: the record is written before the output's link, so a run killed between the two names an output that was never created.

#### Scenario: A rerun refuses an output someone replaced
- **WHEN** a recorded output was replaced by a file with a different identity or different bytes before the rerun
- **THEN** the rerun refuses before publishing anything, naming that path
- **AND** the replaced file, the other recorded outputs and the journal are left as they were

### Requirement: An interrupted migration can be abandoned

`safix migrate --abandon <plan.json>` SHALL remove every output the journal records that still matches its record, remove the recorded staging directories and remove the journal. It SHALL refuse, removing nothing, when no journal exists, when the journal names a different plan, or when any recorded output no longer matches its record; a record whose path holds nothing is already gone and SHALL NOT refuse. Sources SHALL never be touched.

#### Scenario: Abandoning removes only what the journal proves
- **WHEN** an interrupted migration is abandoned
- **THEN** its recorded outputs and staging directories are gone
- **AND** its sources, and any file the journal does not record, are unchanged

#### Scenario: Abandoning refuses a replaced output
- **WHEN** one recorded output no longer matches its record
- **THEN** abandonment refuses naming that path
- **AND** every recorded output and the journal remain

### Requirement: The agenix target carries a root-owned early-user entry as an ordinary entry

Migration to the agenix target SHALL accept an entry whose deployment asks for installation before user creation when that entry is root-owned, and SHALL publish it as an ordinary agenix entry that does not name the request, because agenix installs every secret before users are created.
The receipt SHALL still record the request.

#### Scenario: A root-owned early-user entry migrates to agenix
- **WHEN** a plan targeting agenix carries a whole raw-age entry with `neededForUsers: true` and no non-root owner or group
- **THEN** the migration succeeds
- **AND** the generated declaration holds the entry without a `neededForUsers` field
- **AND** the receipt records `neededForUsers: true` for that entry

#### Scenario: A non-root early-user entry is still refused
- **WHEN** a plan targeting agenix carries an entry with `neededForUsers: true` and a non-root owner
- **THEN** the migration refuses before publication, stating that early-user secrets must be root-owned

#### Scenario: Hooks and templates are still refused for agenix
- **WHEN** a plan targeting agenix carries a restart or reload unit, or a template
- **THEN** the migration refuses before publication, naming the semantic agenix cannot carry

### Requirement: The agenix target names a group for every entry

Every entry the agenix target declares SHALL name its group.
Where the plan gives a group or a gid, that is the group; otherwise the group SHALL be the one agenix 0.18.0 defaults to for the entry's owner, so an owner without a group evaluates under agenix releases whose own default fails for a user that has no group attribute.

#### Scenario: An owner without a group evaluates on nix-darwin
- **WHEN** a plan targeting agenix names an owner and no group or gid
- **THEN** the generated declaration names a group that resolves to the owner's primary group where the owner's user declares one, and to `0` where it does not

#### Scenario: A plan's own group is kept
- **WHEN** a plan targeting agenix names a group or a gid
- **THEN** the generated declaration names that group, exactly as before this requirement

#### Scenario: An entry with no owner names the root group
- **WHEN** a plan targeting agenix names no owner, uid, group or gid
- **THEN** the generated declaration names group `0`

### Requirement: A plan is generated from another tool's own configuration

`safix migrate plan` SHALL read agenix's rules file and hosts' `age.secrets`, agenix-rekey's hosts' `age.rekey` and `age.secrets`, or sops-nix's hosts' `sops.secrets` and the SOPS files they name, and SHALL write a declared plan and the declarations its entries land in.
It SHALL decrypt nothing and SHALL refuse to replace any file it would write.
It SHALL write `declarations.toml` only when every audience is people and no entry names a path, and SHALL say why when it does not.

#### Scenario: An agenix host configuration names, places and grants its entries

- **WHEN** a plan is generated from agenix's example rules and a host configuration declaring `passwordfile-user1`, `named-owner` owned by `getpsyched` and a disabled secret
- **THEN** `declarations.nix` declares `named-owner` with that owner and group and grants both entries to the machine
- **AND** the disabled secret is not in the plan
- **AND** no `declarations.toml` is written, and the report says a machine is granted

#### Scenario: agenix-rekey sources land for the holder and the host

- **WHEN** a plan is generated from an agenix-rekey host with `--holder` and is run
- **THEN** each value opens for the holder and, unless it is intermediary, for the host, and for nobody else
- **AND** the `alnum` generator is declared as a 48-character alphanumeric password
- **AND** the report says the locally rekeyed files are neither migrated nor deleted

#### Scenario: sops-nix secrets land with the audience their metadata names

- **WHEN** a plan is generated from a sops-nix host whose secrets file is encrypted to two admins and is run
- **THEN** each value opens for both admins and not for the server whose key the file does not carry

### Requirement: Every key is named, never guessed

Every public key a source is encrypted to SHALL become a subject named by the subjects file, by the host whose key it is, or by `--holder` for a master identity.
Names sharing a key SHALL be one subject under the first name.
A key nothing names SHALL be refused, listing every secret that uses it and the anchor `.sops.yaml` gives it.
A key claimed by both a person and a machine, and a person named only by card or plugin keys, SHALL be refused.

#### Scenario: An unnamed key is refused

- **WHEN** the subjects file names neither key of an agenix rules file
- **THEN** generation is refused naming each key and `secret1.age` beside it
- **AND** nothing is written

### Requirement: A name safix cannot declare is refused with its rename

An entry name outside safix's alphabet, and two sources reaching one name, SHALL be refused with the `--rename <source>=<name>` that resolves it.

#### Scenario: agenix's leading-hyphen file needs a name

- **WHEN** a plan is generated from a rules file naming `-leading-hyphen-filename.age`
- **THEN** generation is refused with `--rename '-leading-hyphen-filename.age=<name>'`
- **AND** passing that rename generates the plan

### Requirement: Foreign Nix is evaluated under stated restrictions

The rules file SHALL be evaluated with `restrict-eval` confined to its repository and no search path.
A hosts file SHALL be evaluated with nix's defaults, and a flake in nix's pure flake mode.
Each evaluation SHALL print a projection of names, files, placements and public keys alone.

#### Scenario: A rules file cannot read outside its repository

- **WHEN** a rules file reads an absolute path outside its repository
- **THEN** generation is refused with nix's restricted-mode diagnosis

#### Scenario: A flake's store copies are traced back to the flake

- **WHEN** a plan is generated with `--flake` from a flake whose `nixosConfigurations` are the hosts file of another run
- **THEN** `declarations.nix` is the same as that run's
- **AND** every source in the plan is a file in the flake, not its copy in the store

### Requirement: Generated declarations evaluate as safix declarations

The `declarations.nix` the generator writes SHALL evaluate through `mkVault`, giving each entry the recipients the source tool encrypts it to, together with every further key the subjects file names for the same person.

#### Scenario: Each tool's documented example evaluates

- **WHEN** the declarations generated from agenix's, agenix-rekey's and sops-nix's documented examples are evaluated through `mkVault`
- **THEN** each entry's recipients are the keys the source tool's configuration gives it

### Requirement: Placement and generator options carry over where safix declares them

An agenix secret with `symlink = false` SHALL be declared with `delivery = "copy"`.
An agenix-rekey generator's `tags` SHALL be declared as the safix generator's `tags`.
Generator `dependencies` SHALL be reported and not declared, because agenix-rekey's built-in generators read none and a typed safix generator takes none.

#### Scenario: A copied secret and a tagged generator

- **WHEN** a plan is generated from an agenix host with `symlink = false` on a secret and from an agenix-rekey host whose `alnum` generator has the tag `wifi`
- **THEN** the first entry is declared with `delivery = "copy"`
- **AND** the second entry's generator is declared with `tags = [ "wifi" ]`

### Requirement: A declared plan lands every value in its declared entry or none

A `declared` plan SHALL write each value into the entry its `destination.user` holds under the entry's name.
Every written value SHALL be read back under `targetIdentities` and match its source before anything is moved into place.
The written files and their stamps SHALL land in one commit naming no value; an earlier failure SHALL change nothing and publish no receipt.

#### Scenario: A generated agenix plan migrates into safix.toml entries

- **WHEN** a plan generated from an agenix rules file is run in a repository whose `safix.toml` declares the generated entries
- **THEN** one commit holds every entry's ciphertext and stamp
- **AND** each value opens with the identity of each member of its audience to the source's bytes and with no other identity
- **AND** `safix check` reports no drift
- **AND** every source file keeps its bytes

#### Scenario: A value the target identities cannot read back lands nothing

- **WHEN** the plan's `targetIdentities` open none of the written candidates
- **THEN** the run is refused
- **AND** the repository's HEAD and working tree are unchanged
- **AND** no receipt exists

### Requirement: A declared plan states the audience it expects

A declared plan's `recipients` for an entry SHALL equal the recipients the declarations give that entry's file, comparing an SSH key by its type and key alone.
A difference SHALL be refused with the keys the declarations add and the keys they lack.
A declared plan SHALL be refused when it names `deploymentOutput`, `templates` or an entry `deployment`, or when an entry's destination names a file.

#### Scenario: A declaration that widened the audience is refused

- **WHEN** the declarations grant an entry to someone the plan's recipients do not name
- **THEN** the run is refused naming the extra key
- **AND** nothing is written

### Requirement: A declared plan does not overwrite a value

An entry that already holds exactly the source's bytes SHALL be left untouched and reported as already held.
An entry that holds different bytes SHALL be refused.
A declared plan whose receipt exists SHALL be refused, and `--abandon` SHALL refuse a declared plan.

#### Scenario: A completed plan is not run twice

- **WHEN** a declared plan that published its receipt is run again
- **THEN** the run is refused
- **AND** nothing is written

### Requirement: A passphrase-protected identity is asked for once and left nowhere

A plan identity whose `ageKeyFile` is protected by a passphrase SHALL be unlocked once per run, by a passphrase safix reads from the terminal, before any source is read, and once when the plan names the file as both source and target.
The unlocked identities SHALL be held only in safix's memory for the run and SHALL be written to no file.
A run with no controlling terminal SHALL be refused naming the identity, before any source is read.
The receipt SHALL record the identity path the plan named.

#### Scenario: A protected identity on a terminal

- **WHEN** a declared plan whose source and target identity is a passphrase-protected age file runs on a terminal and the passphrase is typed once
- **THEN** the passphrase is asked for once
- **AND** the value opens for the identity behind the passphrase
- **AND** nothing in staging, in the repository or beside the plan holds an unlocked identity afterwards

#### Scenario: A protected identity with no terminal

- **WHEN** the same plan runs with no controlling terminal
- **THEN** the run is refused saying the identity is encrypted with a passphrase and there is no terminal

### Requirement: A plugin identity is read through its plugin

A plan identity file holding an age plugin identity SHALL be passed to `age` and `sops` as it is, and each SHALL run the plugin from `PATH` to read the source and to verify the candidate.

#### Scenario: A plugin source identity

- **WHEN** a declared plan whose source and target identity is a plugin identity runs with the plugin on `PATH`
- **THEN** the value lands, and opens for the plugin identity and for the person's software key
