# secret-installation Specification

## Purpose

Safix’s own installer at system and user scope: supported encrypted formats and identities, private runtime templates, early-user ordering, generation publication, service hooks and coexistence with other secret stores.

## Requirements

### Requirement: The secret store is this package's own and is named nowhere else

The manifest SHALL name a secrets mount point and a symlink path belonging to this package, distinct from any store another component of the host owns, at both scopes.
No entry SHALL be written, symlinked, or removed outside that store except at a path a declaration states.

#### Scenario: The roots are this package's

- **WHEN** a built manifest is read, at either scope
- **THEN** its mount point and its symlink path are this package's own
- **AND** neither is a path any other secret-installation component defaults to

#### Scenario: An entry that declares no path parks in this package's store

- **WHEN** a resolved entry declares no path of its own
- **THEN** the entry type's own default gives it a path inside this package's symlink path
- **AND** the store root and that default are held together by one check against an oracle independent of the default itself, because a root moved without the default turns a collision into a silent write into another store's directory

#### Scenario: A declared path is still honoured

- **WHEN** a resolved entry declares a path
- **THEN** that path is what the manifest carries
- **AND** the refusal of two entries resolving onto one path is unchanged

### Requirement: The manifest is validated by the binary that will read it

The manifest SHALL be checked at build time by this package's own program, in one of two modes: a schema mode that reads no ciphertext, and a document mode that inspects each named ciphertext and verifies declared key paths without private identities or decryption.
A named option SHALL select between them. The program SHALL accept manifests emitted by the modules and reject unsupported schema versions, unknown fields, invalid modes and absent keyed values.

#### Scenario: A malformed manifest does not reach a machine

- **WHEN** the manifest derivation is built
- **THEN** this package's own program checks it as part of that build
- **AND** the mode is the document mode unless the consumer turned validation off, so the weaker mode that never reads ciphertext is not the default
- **AND** a manifest it rejects fails the build

#### Scenario: The schema is held on both sides of the boundary

- **WHEN** a module emits a manifest the installer cannot interpret
- **THEN** the build-time invocation of that installer rejects the manifest
- **AND** activation is not produced for that invalid input

#### Scenario: A mutated manifest is refused by name

- **WHEN** the program is handed a manifest carrying an unknown schema version, an unparsable mode, a key absent from its document, or an unknown field
- **THEN** it refuses, naming the field and what is wrong with it
- **AND** each of those mutations is exercised by a check, so the acceptance of the real manifest is evidence rather than coincidence

#### Scenario: The checking binary is built for the platform that runs it

- **WHEN** the package is cross-built
- **THEN** the build-time check uses a build-platform build of the program and the activation uses a host-platform one
- **AND** the two are separate named options, so a consumer cross-building through a non-default path can redirect either

#### Scenario: The provisioner grows a field

- **WHEN** another secret-installation framework's own manifest builder grows a field this package's manifest does not carry
- **THEN** nothing in this package changes and no check fails, because this package's manifest is its own and is validated against its own schema
- **AND** the retirement of the field-set parity obligation is recorded, because that obligation — and the check that discharged it — was the reason this scenario previously asserted the opposite

### Requirement: The installer runs after the stores it is told to wait for

The installer SHALL be registered under a name of this package's own, so that an ordering against another component's installer is expressible.
It SHALL accept, and honour, a consumer-named list of activation steps and a consumer-named list of units to run after, in whichever of the two activation mechanisms the host uses.
A unit named in that list SHALL itself run before `sysinit.target`, and a named unit the configuration defines with default dependencies SHALL be refused at evaluation.

#### Scenario: The entry has a name of its own

- **WHEN** the system configuration's activation steps are enumerated
- **THEN** this package's installer is a step of its own, not a contribution to a step another component also defines
- **AND** the reason is recorded: two definitions of one step name merge into a single node, and a single node has no edge to state

#### Scenario: The ordering the consumer named is honoured

- **WHEN** a consumer names an activation step or a unit to run after
- **THEN** this package's installer declares that dependency in the mechanism the host is using
- **AND** naming nothing is a supported configuration that leaves the installer unordered

#### Scenario: The mechanism follows the host, not a switch of the provisioner's

- **WHEN** the host manages users through the systemd mechanisms that move secret installation into a unit
- **THEN** this package installs a unit and expresses its ordering as unit ordering
- **WHEN** the host does not
- **THEN** this package installs an activation step and expresses its ordering as a step dependency
- **AND** the selection is made from the host's own options alone, and no switch belonging to another installer is consulted

#### Scenario: A named unit that runs after sysinit is refused

- **WHEN** a consumer names a unit to run after, and the configuration defines that unit with default dependencies left on
- **THEN** evaluation fails with this package's own message naming the unit, stating that the installer runs before `sysinit.target`, and that the ordering would be a cycle
- **AND** a named unit the configuration defines with default dependencies off, or does not define at all, is accepted

#### Scenario: The constraint is stated where the option is described

- **WHEN** a consumer reads the description of the units-to-run-after option
- **THEN** it states that each named unit must run before `sysinit.target`, and that only units this configuration defines are checked

### Requirement: The system-scope identity is derived by this package, excluding only its own store

Where the consumer names no identity, the system-scope module SHALL derive one from the host's ssh host keys, excluding the keys that lie inside this package's own secret store and no others.
The host keys SHALL count as present when the host runs its ssh daemon or, where the host's option set has it, when it generates ssh host keys without running the daemon.

#### Scenario: A host key another store deployed is usable

- **WHEN** the host's ssh host keys lie inside a secret store this package does not own
- **THEN** they are derived as this package's identity
- **AND** the reason is recorded: the exclusion exists to avoid decrypting with a key this installer itself deploys, which is a statement about this package's store and not about the path any store happens to use

#### Scenario: A host key this package deployed is not usable

- **WHEN** a host key lies inside this package's own secret store
- **THEN** it is excluded from the derived identity

#### Scenario: Derivation is a named switch

- **WHEN** a consumer turns the derivation off
- **THEN** only the identity the consumer named is used
- **AND** an identity the consumer named is never replaced by a derived one

#### Scenario: Generated host keys without the daemon are usable

- **WHEN** a host does not run its ssh daemon but generates its ssh host keys
- **THEN** its eligible host keys are derived as this package's identity
- **AND** a host that does neither derives nothing
- **AND** a host whose option set has no host-key generation switch still evaluates, deriving from the daemon switch alone

### Requirement: No usable identity is refused in this package's own words

Where the resolved set is non-empty and no identity is configured or derivable, evaluation SHALL fail with this package's own message, naming this package's identity options.
Sufficiency SHALL count only this package's own identity sources, and no configuration belonging to another framework SHALL suppress the refusal.

#### Scenario: Nothing to decrypt with, refused at evaluation

- **WHEN** a system configuration resolves entries and no identity is configured or derivable
- **THEN** evaluation fails naming this package's identity options
- **AND** it names the age key file, SSH identity paths and GnuPG home options

#### Scenario: Another framework's key configuration does not count

- **WHEN** a consumer's tree configures a key source belonging to another secret-management framework and names no identity of this package's
- **THEN** evaluation still fails, because that configuration is not an identity this package can decrypt with
- **AND** the change is recorded, because such a configuration previously suppressed this refusal

### Requirement: A missing or unreadable identity is refused before decryption

Before decrypting, the installer SHALL check each configured identity path for presence and readability and refuse, naming the paths, the ordering options, and that a store which has not yet run is the usual cause.

#### Scenario: The identity is not there yet, refused before decryption

- **WHEN** the installer runs and a configured identity path is absent or unreadable
- **THEN** it stops before decrypting, naming each path and how it failed, and names the ordering options as the remedy
- **AND** it states that a foreign store which has not run yet is the usual cause

#### Scenario: The limit of the activation check is stated

- **WHEN** the installer's identity refusal is reported
- **THEN** it states that presence and readability were checked and decryption was not

### Requirement: Another component's secret store is left exactly as it was

The installer SHALL NOT remove, replace, mount over, or write into a store it did not create.

#### Scenario: The store this package did not create survives

- **WHEN** the installer runs on a host where another component owns a secret store
- **THEN** that store's directory, its mount, and its contents are unchanged afterwards
- **AND** this is held against this package's own installer binary rather than only against an evaluation, because the removal it exists to avoid is a runtime branch

#### Scenario: A pre-existing regular destination is protected

- **WHEN** the installer binary is pointed at a symlink path that exists and is not a symlink
- **THEN** it refuses without removing or replacing that path
- **AND** the existing contents and live generation remain unchanged

#### Scenario: What is not claimed

- **WHEN** the coexistence this capability establishes is documented
- **THEN** it states that it covers this package's own installer
- **AND** that a consumer writing another framework's secrets option directly, on such a host, still collides with that framework's own store

### Requirement: safix installs its resolved set with its own program at system scope

At system scope the package SHALL build its own installer manifest and invoke its own installer, published as a subcommand of its own command-line program, against it.
It SHALL NOT read, define, or depend on any option belonging to another secret-management framework in order to do so.

#### Scenario: One installer, and it is this package's own program

- **WHEN** a system configuration establishes a non-empty resolved set
- **THEN** the configuration carries an activation invocation of this package's own program, naming a manifest this package built
- **AND** no option outside this package's own namespace and the host's own activation, unit and ssh options is read to construct either

#### Scenario: The resolved set is typed by this package

- **WHEN** an entry of the resolved set is read back before the manifest is built
- **THEN** it has passed through an entry type this package declares in its own files, carrying the entry's name, key, path, mode, owner, group, uid, gid, document, format and unit lists
- **AND** the refusals for a document that does not exist and a document outside the nix store are carried by this package's manifest builder, where they were before, because the type carries neither

#### Scenario: What a consumer reads to see what arrived

- **WHEN** a consumer inspects what this package established on a system configuration
- **THEN** one option of this package's namespace carries the resolved set, and it is the same option the manifest is built from
- **AND** the migration records which option of the other framework's namespace each setting a consumer may have tuned is renamed to

### Requirement: The manifest schema is this package's own, versioned, and defined once

The manifest SHALL be defined once, in the runtime library, and emitted by both scopes' modules against that one definition.
It SHALL carry a schema version, and a manifest naming a version the program does not know SHALL be refused naming both versions rather than decoded on a best-effort basis.
Unknown fields SHALL be refused rather than ignored.

#### Scenario: One definition, two emitters

- **WHEN** the system-scope and user-scope manifests are compared against the runtime library's own definition
- **THEN** both parse against it with no field left over and none missing
- **AND** the definition is the single place the schema is written down

#### Scenario: An unknown version is a diagnosis

- **WHEN** the program reads a manifest whose version it does not know
- **THEN** it refuses, naming the version it read and the version it supports
- **AND** the reason the field exists is recorded: a decoder that silently ignores what it does not understand turns a schema change into a wrong installation rather than a message

#### Scenario: A document edit still changes the derivation

- **WHEN** a ciphertext document a manifest names is edited
- **THEN** the manifest derivation's output changes, because the manifest carries a hash over the documents it names
- **AND** the installer ignores that field entirely, so its only purpose — making the derivation a function of the ciphertext — is stated rather than inferred

### Requirement: Installation is a subcommand of this package's own command

The installer SHALL be a verb of the package's command-line program, taking a manifest path, a check mode, a switch that skips user and group resolution, and a dry-run switch, and SHALL honour the host's own dry-activation signal as implying the last.

#### Scenario: The verb and its arguments

- **WHEN** the verb is invoked with a manifest path
- **THEN** it installs that manifest's entries
- **AND** its check mode selects between validating the schema alone, validating against each document, and not validating at all

#### Scenario: A dry activation does not publish or propagate

- **WHEN** the verb runs under the dry-run switch, or under the host's own dry-activation signal
- **THEN** decryption and rendering may use a private candidate but no live or external link changes
- **AND** the private candidate is removed without pruning published generations or invoking service hooks

#### Scenario: The verb is machine-facing and says so

- **WHEN** the command's help enumerates its verbs
- **THEN** this verb is listed with the others and described as the one an activation runs rather than one an operator types
- **AND** nothing about its presence changes what the operator-facing verbs do

### Requirement: The user scope installs rather than delegating

At user scope safix SHALL build its own manifest and install under the session runtime directory without mounting filesystems or changing ownership. Declared restart and reload hooks SHALL use the user service manager, execute only for changed values after publication, and report failures. Dry runs SHALL invoke no hook. On darwin the user service manager is launchd's gui domain, and a reload hook SHALL be refused at evaluation.

#### Scenario: User hooks are not silently discarded
- **WHEN** a user secret changes and names a restart hook
- **THEN** the user manager receives that hook after the new value is available
- **AND** a nonzero manager status is reported

#### Scenario: The user scope carries an installer of its own

- **WHEN** a user profile establishes a non-empty resolved set
- **THEN** the profile carries this package's own manifest and an invocation of this package's own program against it
- **AND** no module belonging to another secret-management framework is imported or configured to make that happen

#### Scenario: The runtime directory is resolved per platform

- **WHEN** the installer expands the store roots at user scope
- **THEN** it uses the session's runtime directory on linux and the platform's own per-user temporary directory on darwin

#### Scenario: What user mode does not do

- **WHEN** a user-mode installation runs
- **THEN** it mounts no filesystem and changes no file's ownership
- **AND** declared hooks target only the user service manager, never the system manager

#### Scenario: The user-scope path change is recorded

- **WHEN** a consumer migrating a user profile reads the migration note
- **THEN** it names the path a secret arrived at before and the path it arrives at now
- **AND** it states that the new location is a runtime directory, so a secret does not survive a reboot without a login

#### Scenario: A key file can be minted at activation

- **WHEN** a user profile turns on key generation and the configured key file is absent
- **THEN** the activation mints one before installing
- **AND** the switch defaults off, so adopting this capability changes no existing profile's behaviour

#### Scenario: A darwin user hook restarts a launchd agent

- **WHEN** a user secret changes on darwin and names a restart hook
- **THEN** the installer asks launchd to restart that label in the user's gui domain, after publication
- **AND** a nonzero status is reported

#### Scenario: A darwin user reload hook is refused

- **WHEN** a home-manager profile evaluated for darwin declares a reload hook on an entry or a template
- **THEN** evaluation fails naming the entry, stating that launchd has no reload verb, and naming restart hooks as the remedy

### Requirement: A real activation is exercised on a booted host

The capability's central claim — that entries arrive, at their declared modes and owners, in generations that rotate and prune — SHALL be held by a test that boots a machine and reads the installed store, not only by evaluations and sandboxed invocations.

#### Scenario: A booted host holds its secrets

- **WHEN** a machine importing this package's system module and resolving entries boots
- **THEN** each entry's file exists inside the store at its declared mode and ownership
- **AND** the store's symlink names the first generation

#### Scenario: A second activation rotates and prunes

- **WHEN** the same machine activates again with a changed entry
- **THEN** a new generation directory is created, the symlink moves to it, and the count of retained generations obeys the configured limit
- **AND** a unit an entry names for restart is observed restarted

### Requirement: Formats and identity kinds are explicit

The installer SHALL support raw age and SOPS YAML, JSON, dotenv, INI and binary with configured age or GnuPG identities where the format supports them. An empty key SHALL install a whole document. A keyed byte envelope SHALL decode to the original bytes, including intentional empty values.

#### Scenario: Binary value and whole document
- **WHEN** a manifest selects a binary value or a whole binary document
- **THEN** the installed bytes equal the encrypted source value without replacement characters or trimming

### Requirement: Templates render only at runtime

Templates SHALL substitute declared secret placeholders only in private runtime state. Undefined references, colliding paths and traversal SHALL fail before live generation promotion. Modes, ownership and hooks SHALL apply to rendered files.

#### Scenario: An undefined template reference
- **WHEN** a template references an unavailable secret
- **THEN** installation refuses and the live generation remains unchanged

### Requirement: Early-user secrets precede user creation

Secrets marked `neededFor = "users"` SHALL be installed in a separate root-owned store before user creation in either supported activation mechanism. Normal secrets SHALL remain after user creation. User-scope early secrets, non-root early ownership and modes granting group or other access SHALL be refused.

#### Scenario: A user's password file exists before account creation
- **WHEN** a system creates a user from an early secret
- **THEN** that secret is readable at its declared path before the user-creation step executes

### Requirement: Installed secrets precede ordinary services

Where the host installs through units, both installer units SHALL be ordered before `sysinit.target`, so a service with default dependencies starts only after the installer unit has finished.
Being wanted by `sysinit.target` SHALL NOT be relied on for ordering, because a wanting edge pulls a unit in without ordering it.

#### Scenario: A service with default dependencies sees its secret at start

- **WHEN** a host that installs through units boots with a oneshot service that has default dependencies, names no ordering against the installer, and tests for an installed secret at start
- **THEN** that service is active, because the secret existed when it started

#### Scenario: The ordering is held structurally as well

- **WHEN** a system configuration that installs through units is evaluated
- **THEN** each installer unit declares `sysinit.target` among the units it runs before
- **AND** on a booted host `sysinit.target` lists the normal installer unit among the units it runs after, because the observed start of one service is timing-dependent and does not on its own prove the ordering

### Requirement: Installer units stop at shutdown without an ordering cycle

The normal installer unit SHALL conflict with `shutdown.target` and be ordered before it.
The installer unit that precedes user creation SHALL NOT conflict with `shutdown.target` or be ordered before it, because user creation and the local file systems' prerequisites lie between it and its key mount, and a stop job for it closes that loop at shutdown.
Both units SHALL be ordered after the mounts holding configured identity paths without requiring them.

#### Scenario: The shutdown edges are on the normal unit only

- **WHEN** a system configuration that installs through units and declares an early entry is evaluated
- **THEN** the normal installer unit conflicts with `shutdown.target` and is ordered before it
- **AND** the pre-user installer unit does neither
- **AND** both order after the identity mounts through a wanting edge, and neither carries a requiring mount edge

#### Scenario: A key on an initrd mount survives a reboot cleanly

- **WHEN** a host with userborn and an early entry keeps its identity on a mount needed for boot, boots, shuts down and boots again
- **THEN** the early secret is installed on both boots and the user created from it has its password
- **AND** the previous boot's service-manager journal records a reached system shutdown and no line reporting an ordering cycle

### Requirement: The pre-user installer unit has no boot-time ordering cycle

The installer unit that precedes user creation SHALL NOT be ordered after the local file systems target, because user creation precedes that target's prerequisites and the edge closes a boot-time ordering cycle.
Its ordering after the identity mounts SHALL come from the mount edge alone.

#### Scenario: The pre-user unit is not ordered after the local file systems

- **WHEN** a system configuration that installs through units and declares an early entry is evaluated
- **THEN** the pre-user installer unit does not list `local-fs.target` among the units it runs after
- **AND** on a booted host with userborn it is active on every boot, rather than having its start job deleted to break a cycle

### Requirement: The secret store is never swappable

On linux the system-scope store SHALL be ramfs by default, and tmpfs mounted with `noswap` where tmpfs is requested.
Where the kernel rejects `noswap` as an invalid argument, the installer SHALL mount ramfs instead, say so, and SHALL NOT mount a tmpfs without `noswap`.
Any other mount failure SHALL be refused, naming the filesystem and the path.

#### Scenario: The guarantee is linux's

- **WHEN** the system scope installs on darwin
- **THEN** this requirement does not apply, and the darwin store's weaker guarantee is the requirement that states it

#### Scenario: A kernel without noswap gets ramfs

- **WHEN** tmpfs is requested and the `noswap` mount fails with an invalid-argument error
- **THEN** the installer mounts ramfs at the same mount point with the same flags and mode
- **AND** its commentary names the mount point and states that ramfs was mounted because `noswap` was refused
- **AND** no mount without `noswap` is attempted

#### Scenario: Other mount failures are refused

- **WHEN** the tmpfs mount fails with any error other than an invalid argument, or the ramfs fallback itself fails
- **THEN** the installer refuses with the mount-failed error, naming the filesystem it last attempted and the path
- **AND** nothing is decrypted

### Requirement: An existing store is reused only when it is itself a conforming mount

An existing store SHALL be reused only when the mount point is itself a mount whose type and options satisfy the requirement "The secret store is never swappable", as read from the mount table, and otherwise a store SHALL be mounted.

#### Scenario: A fallback store is not mounted over on the next activation

- **WHEN** tmpfs is requested and the mount point is itself a ramfs mount, or a tmpfs mount with `noswap` among its options
- **THEN** no filesystem is mounted, and the existing store is used

#### Scenario: A ramfs request accepts only ramfs

- **WHEN** tmpfs is not requested and the mount point is itself a ramfs mount
- **THEN** no filesystem is mounted, and the existing store is used
- **AND** when the mount point is instead a tmpfs mount, with or without `noswap`, ramfs is mounted over it

#### Scenario: A directory on a containing tmpfs is not taken for a store

- **WHEN** the mount point is a directory that is not itself a mount, on a filesystem such as a tmpfs `/run`
- **THEN** the installer mounts the requested store at the mount point, whether or not tmpfs is requested

#### Scenario: A swappable tmpfs store is mounted over

- **WHEN** tmpfs is requested and the mount point is itself a tmpfs mount without `noswap` among its options
- **THEN** the installer mounts a tmpfs with `noswap`, or ramfs where `noswap` is refused, over it before writing any secret

#### Scenario: An unreadable mount table is refused

- **WHEN** the installer cannot read the mount table on a system-scope install
- **THEN** it refuses with the file-unreadable error naming the mount table
- **AND** nothing is mounted or decrypted

#### Scenario: A booted host's store is its own mount

- **WHEN** a host boots and installs with tmpfs requested on a kernel that accepts `noswap`
- **THEN** the mount table lists the store mount point as a mount of type tmpfs with `noswap` among its options
- **AND** on a host with the default, the mount table lists it as a mount of type ramfs

#### Scenario: A live change of filesystem type is documented

- **WHEN** a consumer reads the description of the tmpfs option
- **THEN** it states that turning the option on for a running host keeps the existing ramfs until reboot
- **AND** that turning it off mounts ramfs over the existing tmpfs, whose earlier generations stay in memory, unreachable, until reboot
- **AND** that a running tmpfs store without `noswap` gets a `noswap` store mounted over it, whose earlier generations stay in memory, unreachable, until reboot

### Requirement: nix-darwin hosts consume safix at system scope

The package SHALL publish a nix-darwin consumption module that resolves the same declarations as the NixOS module and installs them with this package's own program at system scope.
It SHALL read no option outside its own namespace and nix-darwin's own activation, launchd, user, networking and ssh options.

#### Scenario: A nix-darwin system with resolved entries installs them

- **WHEN** a nix-darwin configuration imports the module and resolves a non-empty set
- **THEN** it carries a manifest this package built, at this package's own roots, and an invocation of this package's own program against it

#### Scenario: Nothing declared, nothing installed

- **WHEN** a nix-darwin configuration imports the module and resolves nothing
- **THEN** it carries no installer invocation and no installer daemon

### Requirement: The darwin store is a memory filesystem whose swap exposure is stated

On darwin the system store SHALL be a tmpfs mounted at the store's mount point with device files, set-id and execution disabled, honouring ownership.
An existing mount SHALL be reused only when the platform reports a tmpfs mounted at that exact path that honours ownership; otherwise one SHALL be mounted, and nothing SHALL be written until the same report confirms it.
That the store's pages may reach the platform's encrypted swap SHALL be stated wherever the store is documented.

#### Scenario: A directory that is not a store is mounted over

- **WHEN** the mount point is a directory on the data volume, a disk-image volume, a tmpfs mounted elsewhere, or a tmpfs that ignores ownership
- **THEN** the installer mounts a tmpfs at the mount point before writing any secret

#### Scenario: A store already in place is reused

- **WHEN** the mount point is itself a tmpfs mount honouring ownership
- **THEN** no filesystem is mounted and the existing store is used

#### Scenario: A mount that does not take is refused

- **WHEN** mounting fails, or succeeds but the platform then reports no tmpfs at the mount point
- **THEN** the installer refuses with the mount-failed error naming tmpfs and the path
- **AND** nothing is decrypted

#### Scenario: The weaker guarantee is stated, not implied

- **WHEN** a consumer reads the darwin module's documentation or this capability
- **THEN** it states that the store does not survive a restart and is never written to a disk filesystem by safix
- **AND** that its pages may be written to the platform's swap files, which macOS encrypts, and that safix cannot prevent this
- **AND** that the never-swappable guarantee is linux's

### Requirement: The darwin installer runs during activation after user creation and at every boot

During a nix-darwin activation the installer SHALL run once, after user creation and host-key generation and before configuration files and launchd jobs are put in place, and a failed install SHALL fail the activation after the remaining steps run.
A launchd daemon of this package's own name SHALL install again at every boot, after the store volume is present.

#### Scenario: Position in the activation

- **WHEN** a nix-darwin configuration with resolved entries is evaluated
- **THEN** its activation script invokes the installer once, after the step creating users and the step generating host keys, and before the steps placing `/etc` and loading launchd jobs

#### Scenario: A failed install fails the activation at its end

- **WHEN** the installer refuses during activation
- **THEN** the remaining activation steps run and the activation then exits non-zero naming safix

#### Scenario: The boot installer

- **WHEN** a nix-darwin configuration with resolved entries is evaluated
- **THEN** it declares a launchd daemon labelled with this package's own name that runs the installer at load, is not kept alive, and waits for the store volume first

### Requirement: darwin's lack of service ordering at boot is stated

The package SHALL state that on darwin installed secrets do not precede other launchd jobs at boot, and SHALL document how a job waits for a secret's path.

#### Scenario: The documentation says what launchd does not do

- **WHEN** a consumer reads the darwin guide
- **THEN** it states that at boot the installer runs beside, not before, other launchd jobs
- **AND** it shows a job waiting on its secret's path before starting

### Requirement: darwin hooks restart launchd jobs and reload hooks are refused

On darwin a restart hook SHALL name a launchd label and SHALL restart that job in the system domain after publication, for changed values only, reporting a nonzero status.
A reload hook on an entry or a template SHALL be refused at evaluation and by the installer before anything is mounted.

#### Scenario: A changed secret restarts its job

- **WHEN** a darwin system secret changes and names a restart hook
- **THEN** launchd is asked to restart that label in the system domain after publication
- **AND** no NixOS activation list is written

#### Scenario: A restart that fails names the jobs left on old values

- **WHEN** launchctl refuses a restart, or cannot be run at all, after the new values are published
- **THEN** every other named label is still restarted
- **AND** the installer refuses with the post-publication hook refusal, stating that the new values are published and naming each label not restarted with launchctl's exit status or the reason it could not be run

#### Scenario: A reload hook is refused at evaluation

- **WHEN** a nix-darwin configuration declares a reload hook on an entry or a template
- **THEN** evaluation fails naming it, stating that launchd has no reload verb, and naming restart hooks as the remedy

#### Scenario: A reload hook is refused by the installer

- **WHEN** the darwin installer reads a manifest naming a reload hook
- **THEN** it refuses naming the entry before mounting or decrypting anything

### Requirement: Early-user secrets are refused on nix-darwin

A nix-darwin configuration declaring an entry of any phase but services SHALL fail evaluation with this package's own message, because nix-darwin sets no user password from a file, has no initrd, installs no boot loader, and has no activation step another can be ordered after.

#### Scenario: neededForUsers is refused by name

- **WHEN** a nix-darwin configuration resolves an entry with `neededFor` set to `users`, `activation`, `initrd` or `bootloader`
- **THEN** evaluation fails naming the entry and stating why the phase has no use there

### Requirement: The darwin host identity is derived from nix-darwin's host keys

Where no identity is named and derivation is on, the darwin module SHALL derive the ed25519 host keys nix-darwin declares, excluding keys inside this package's own store, without consulting whether the ssh daemon is enabled.

#### Scenario: The default host key is derived

- **WHEN** a nix-darwin configuration names no identity
- **THEN** the manifest's ssh identities are the ed25519 host keys nix-darwin declares

#### Scenario: Named, switched off, or inside the store

- **WHEN** an identity is named, derivation is turned off, or the host key lies inside this package's store
- **THEN** nothing is derived

### Requirement: darwin owners and groups resolve in the local directory

On darwin the installer SHALL resolve owner and group names in the local directory node only, never a network directory, and a name containing `/` SHALL resolve to nothing.

#### Scenario: A local account resolves

- **WHEN** a darwin manifest names an owner or group the local directory holds
- **THEN** the installed file carries that account's identifier

#### Scenario: An unknown name is refused

- **WHEN** a darwin manifest names an owner or group the local directory does not hold
- **THEN** the installer refuses naming the entry and the name, as on linux

### Requirement: A Linux hook that fails names the units left on old values

On Linux a restart or reload hook run through systemctl after publication SHALL run systemctl once for each unit, and SHALL attempt every named unit whatever an earlier one returned.
When any unit is not restarted or reloaded, the installer SHALL refuse with the post-publication hook refusal, stating that the new values are published and naming each such unit with its verb and with systemctl's exit status or the reason systemctl could not be run.

#### Scenario: A refused unit does not stop the rest

- **WHEN** systemctl refuses to restart one unit after the new values are published
- **THEN** every other named unit is still restarted or reloaded
- **AND** the installer refuses with the post-publication hook refusal, stating that the new values are published and naming that unit, its verb and systemctl's exit status

#### Scenario: A systemctl that cannot be run names every unit

- **WHEN** systemctl cannot be run at all after the new values are published
- **THEN** the installer refuses with the post-publication hook refusal, stating that the new values are published and naming every unit with its verb and the reason systemctl could not be run

#### Scenario: Units that took are not named

- **WHEN** some units are restarted or reloaded and others are not
- **THEN** the refusal names only the units that were not

### Requirement: An installation is bounded and a stopped one keeps the previous generation

Every path that runs `safix install` SHALL stop it after `safix.installer.timeout` seconds, 300 by default, with `null` meaning no bound.
A stopped installation SHALL exit non-zero, print a line naming the option, and leave the store's symlink naming the generation it named before, or the new generation complete.

#### Scenario: A hung installation during a switch

- **WHEN** a NixOS host switches to a configuration whose installer does not finish within its bound
- **THEN** the installer unit fails, the switch reports the failure, and the journal names `safix.installer.timeout`
- **AND** the store's symlink and values are those of the previous generation

#### Scenario: The default bound is in every install script

- **WHEN** a NixOS or nix-darwin configuration is evaluated with the default options
- **THEN** its install script runs `safix install` under `timeout` with a 300-second bound

### Requirement: RSA host keys are derived only when asked for

`safix.identity.deriveHostKeyTypes` SHALL choose, in order, the host key types the system-scope identity is derived from, and SHALL default to `[ "ed25519" ]`.
With `"rsa"` named, an RSA host key SHALL be derived after or before the ed25519 one in the order given, and SHALL be handed to sops and age as an SSH identity rather than converted.

#### Scenario: The default derives the ed25519 host key alone

- **WHEN** a host declares both an ed25519 and an RSA host key and leaves `deriveHostKeyTypes` unset
- **THEN** the derived host identities are the ed25519 key's path alone

#### Scenario: RSA is derived once named

- **WHEN** the same host sets `deriveHostKeyTypes = [ "ed25519" "rsa" ]`
- **THEN** the derived host identities are the ed25519 key's path and then the RSA key's

#### Scenario: The order is the list's

- **WHEN** it sets `deriveHostKeyTypes = [ "rsa" "ed25519" ]`
- **THEN** the RSA key's path comes first

### Requirement: An entry may be delivered as a copy

An entry or template declaring `delivery = "copy"` SHALL be installed as a regular file at its path, holding the value, with its declared mode, owner and group, replaced by a rename so that a reader sees the old file or the new one.
A copy SHALL be placed at `<secretsMountPoint>/copy/<name>` or on a filesystem no weaker than the store, and any other placement SHALL be refused before anything is decrypted.
The installation SHALL NOT replace a file at a copy's path that it did not place there.

#### Scenario: A copy is a regular file replaced whole

- **WHEN** an entry delivered as a copy is installed twice
- **THEN** its path is a regular file holding the value at its declared mode
- **AND** the second installation replaces it with a new file rather than rewriting it in place

#### Scenario: A foreign file is never replaced

- **WHEN** a file the installation did not place exists at a copy's path
- **THEN** the installation refuses naming the path, and the file is unchanged

#### Scenario: A copy on a disk filesystem is refused

- **WHEN** a system-scope copy names a path on a filesystem that is neither ramfs nor tmpfs mounted `noswap`
- **THEN** the installation refuses with `safix::install_copy_destination_unsafe` before decrypting anything

### Requirement: A stale copy is deleted after publication

The store SHALL record the paths of the copies it placed, and no value.
After a new generation is published, the installation SHALL delete every recorded copy whose entry is no longer installed as a copy, except a path some entry now links, and SHALL keep in the record a copy it could not delete.

#### Scenario: An entry removed takes its copy

- **WHEN** an entry delivered as a copy is removed from the manifest and the next installation runs
- **THEN** the copy no longer exists and the record no longer lists it

#### Scenario: A copy that becomes a link stays a link

- **WHEN** an entry delivered as a copy is changed to a link at the same path
- **THEN** the path is a link into the current generation, and later installations leave it

### Requirement: Activation-phase secrets precede the steps that wait for them

Secrets marked `neededFor = "activation"` SHALL be installed by the activation step `safixInstallActivationSecrets` into a separate root-owned store, under either activation mechanism, before any activation step that names it among its dependencies.

#### Scenario: An activation step reads its secret

- **WHEN** an activation step ordered after `safixInstallActivationSecrets` reads an activation-phase secret at boot
- **THEN** it reads the decrypted value, root-owned with mode 0400

### Requirement: Initrd-phase secrets are installed in the initrd and leave nothing behind

Secrets marked `neededFor = "initrd"` SHALL be installed in the systemd initrd, before `cryptsetup-pre.target` and `local-fs-pre.target`, decrypted with the initrd identity alone, into a memory store that SHALL be emptied and unmounted before the switch to the root filesystem.
An initrd identity in the Nix store, or embedded in the initrd without `safix.initrd.acceptUnencryptedIdentity`, SHALL be refused at evaluation.

#### Scenario: A value reaches the initrd and not the system

- **WHEN** a host with an initrd-phase entry and an embedded initrd identity boots
- **THEN** an initrd unit ordered after the installer reads the value from a ramfs store
- **AND** after the switch to the root filesystem neither the store, its link nor the identity exists

#### Scenario: An embedded identity needs explicit acceptance

- **WHEN** a configuration sets `safix.initrd.identity.embedFrom` without `safix.initrd.acceptUnencryptedIdentity`
- **THEN** evaluation fails stating that the initrd lies unencrypted on most machines

### Requirement: The retired neededForUsers is refused naming its replacement

A configuration, a nix declaration or a `safix.toml` declaration that sets `neededForUsers` or `needed_for_users` SHALL fail evaluation or parsing with a message naming `neededFor = "users"` (or `needed_for = "users"`), rather than with an unknown-option error.

#### Scenario: A 0.6 configuration is told the new name

- **WHEN** an entry sets `neededForUsers = true`
- **THEN** evaluation fails with a message naming the entry and `neededFor = "users"`

#### Scenario: A 0.6 safix.toml is told the new name

- **WHEN** a declaration in `safix.toml` sets `needed_for_users = true`
- **THEN** parsing refuses the field by name, stating that `needed_for = "users"` replaced it

### Requirement: A template's text may come from a file

A template SHALL take its text from `content` or from `file`, read at evaluation, and SHALL be refused at evaluation when both or neither are set.
A template's rendered name SHALL be its `name`, defaulting to its attribute name, and two templates of one name SHALL be refused.

#### Scenario: A template read from a file under another name

- **WHEN** a template sets `file` to a file holding placeholders and `name` to another name
- **THEN** the rendered template is installed under that name with the file's text substituted

#### Scenario: Both sources are refused

- **WHEN** a template sets both `file` and `content`
- **THEN** evaluation fails naming the template

### Requirement: An SSH key may be read from a command

An installation whose manifest names `ageSshKeyCommand` SHALL run that argument vector without a shell, read the SSH private key from its standard output into memory, and convert it by handing it to the converter on standard input.
The key SHALL NOT be written to a file or placed in an argument vector, and a command that fails, prints nothing or prints a key that does not convert SHALL refuse the installation.

#### Scenario: The command's key decrypts

- **WHEN** a manifest's only identity is a command printing an ed25519 key whose age form is a document's recipient
- **THEN** the installation decrypts the document, and its output does not contain the key

#### Scenario: A failing command is a refusal

- **WHEN** the command exits non-zero
- **THEN** the installation refuses with `safix::install_ssh_key_command_failed`, naming the program and the exit status

### Requirement: A host installs a converted certificate or key

`safix.convertedSecrets.<name>` SHALL install the certificate, chain, issuers or PKCS#8 key held by the resolved secret `from` names, in the encoding `format` names, at every scope, as an entry of `safix.secrets` of its own.
The entry SHALL read its source's document, key and ciphertext format, and the manifest SHALL carry `conversion` for it and for no other entry.
The value SHALL be converted in memory after decryption and before the generation is made.

#### Scenario: A service is handed DER

- **WHEN** a host declares `"tls.der"` from a resolved PEM bundle as `x509_certificate` in `der`
- **THEN** the installed file equals what `openssl x509 -outform DER` writes from the bundle's first certificate, and the bundle's own file is unchanged

#### Scenario: A value that does not convert keeps the previous generation

- **WHEN** the source's value no longer holds what a converted entry asks for
- **THEN** the installation refuses with `safix::key_unconvertible` naming the entry, and the live generation is the one before it

#### Scenario: A conversion a host cannot carry out is refused before activation

- **WHEN** a converted secret takes the name of a resolved one, reads from an unresolved or a converted one, or asks for a chain in `der`
- **THEN** evaluation fails naming it
- **AND** a manifest whose template references a secret converted to `der` fails its check

### Requirement: A pending machine's installation refuses before it touches the store

The installer SHALL refuse with `safix::machine_pending` and a non-zero exit on a machine declared pending, as an activation script, a unit, a launchd job and a dry activation alike, before it creates, mounts or changes anything, so a previous generation stays installed.
It SHALL first print, each whole on a line of its own, the recipients of the identities the profile names, and the refusal SHALL name the declaration to change and `safix fix`.
Identity generation SHALL run before it.

#### Scenario: A pending host boots

- **WHEN** a pending host with `generateKey` and the installer unit boots for the first time
- **THEN** its key file exists, the unit is failed, and its journal holds the code and the recipient of that key
- **AND** a unit that requires the installer unit and is ordered after it is not started

#### Scenario: The host is enrolled

- **WHEN** the same host switches to a configuration whose files are encrypted to that recipient
- **THEN** the real value is installed and the unit that waited starts

#### Scenario: An enrolled host is marked pending again

- **WHEN** a host holding a generation switches to a pending configuration, installed by a unit or by a script
- **THEN** the switch exits non-zero and the generation and its values are as they were

### Requirement: A pending machine cannot hold a value its owner needs to get in

Evaluation SHALL refuse an entry of the `users`, `initrd` or `bootloader` phase on a pending machine, naming the entry, the machine and the two ways on: give the host an identity first, or withhold the entry.

#### Scenario: A password file on a pending machine

- **WHEN** an entry with `neededFor = "users"` resolves on a pending machine
- **THEN** evaluation fails naming the entry and the machine

### Requirement: What reaches a disk outside the store's filesystem is stated

Wherever the documentation says that an installed value is kept out of a disk or of swap, it SHALL say that hibernation writes the store to the resume device whatever filesystem the store is on, and that a snapshot of a virtual machine's memory and a kernel crash dump hold it in the same way.
It SHALL name as remedies `security.protectKernelImage` or the `nohibernate` kernel parameter, and a resume device encrypted with a key that is not on the disk.

#### Scenario: The threat model names hibernation

- **WHEN** a reader looks up where installed values are on a NixOS host
- **THEN** the page limits the promise about disks and swap to a host that does not hibernate, and names the remedies

#### Scenario: A hibernation image holds a ramfs store

- **WHEN** a machine that installed a value into its ramfs store hibernates to an unencrypted swap device
- **THEN** the value is found by reading that device, where it was not found before

### Requirement: A host that can hibernate in plaintext is warned

The NixOS module SHALL warn when it installs a value that outlives the boot and the configuration can write a hibernation image to a device not known to be encrypted.
The warning SHALL name the device, the remedies and `safix.installer.acceptHibernation`, which silences it.

#### Scenario: An EFI host with a swap partition

- **WHEN** a configuration boots with systemd-boot, declares an unencrypted swap device and installs a value
- **THEN** evaluation warns, naming the device

#### Scenario: A resume device without EFI

- **WHEN** a configuration boots with GRUB from a BIOS, sets `boot.resumeDevice` and installs a value
- **THEN** evaluation warns, naming the device

#### Scenario: The exposure is acknowledged

- **WHEN** the configuration sets `safix.installer.acceptHibernation`
- **THEN** evaluation does not warn

### Requirement: A host that cannot hibernate in plaintext is not warned

The NixOS module SHALL NOT warn about hibernation where the kernel or systemd would refuse it, or where every device the image could go to is encrypted with a random key or is a declared LUKS volume with no key file.

#### Scenario: The kernel refuses

- **WHEN** the kernel parameters hold `nohibernate`, as `security.protectKernelImage` and ZFS set it, or `hibernate=no` or `lockdown=`
- **THEN** evaluation does not warn

#### Scenario: systemd refuses

- **WHEN** `sleep.conf` or masked targets leave no operation that hibernates
- **THEN** evaluation does not warn

#### Scenario: There is nowhere to write an image

- **WHEN** the configuration declares no swap or zram swap alone, is a container, or boots without EFI and names no resume device
- **THEN** evaluation does not warn

#### Scenario: The image would be encrypted

- **WHEN** the only swap device is encrypted with a random key, or it or the filesystem under the swap file is a LUKS volume with no key file
- **THEN** evaluation does not warn

### Requirement: Bootloader-phase secrets exist before the boot loader is installed

Secrets marked `neededFor = "bootloader"` SHALL be installed into a separate root-owned memory store immediately before the program that installs the boot loader runs, for every action that installs it and whichever boot loader is configured.
A host with no such secret SHALL run NixOS's own program unchanged.

#### Scenario: The first switch

- **WHEN** a host first switches to a configuration whose `boot.initrd.secrets` or GRUB password file names a bootloader-phase secret
- **THEN** the switch succeeds and the boot partition holds the value

#### Scenario: A rotated value

- **WHEN** a host switches to a configuration with a new value for the secret
- **THEN** the boot partition holds the new value after that switch

#### Scenario: A rollback

- **WHEN** a host switches back to an earlier generation
- **THEN** the boot partition holds the value that generation was built with

#### Scenario: A new root

- **WHEN** a new root is entered as `nixos-install` enters it and its configuration is installed for the next boot
- **THEN** its boot partition holds the value

### Requirement: The bootloader phase fails closed and leaves nothing behind

Where the installation of a bootloader-phase secret fails, the boot loader's program SHALL NOT run and the switch SHALL fail.
The store and its link SHALL be removed when the boot loader's program has ended, however it ended and not before, and the stores of the other phases SHALL NOT be changed.
A store that cannot be removed SHALL fail the switch, naming where it is.

#### Scenario: The next boot's configuration does not disturb the running one

- **WHEN** a configuration is installed with `switch-to-configuration boot`
- **THEN** the boot partition holds its value, and the running system's activation-phase store is unchanged
- **AND** the bootloader-phase store no longer exists

#### Scenario: A failed installation

- **WHEN** the identity cannot be read at the switch
- **THEN** the switch fails saying the boot loader was not touched, and no file on the boot partition has changed

#### Scenario: A signal

- **WHEN** the program that installs the boot loader is sent SIGTERM while the boot loader is being installed
- **THEN** the boot loader still reads the value, and afterwards the store is removed and the program ends in failure

#### Scenario: A store that stays

- **WHEN** the store cannot be removed
- **THEN** the switch fails naming the directory

### Requirement: An initrd's copy does not outlive the initrd

Evaluation SHALL refuse a `boot.initrd.secrets` destination under `/run` whose source is a bootloader-phase secret, and one under the link of any phase's store or the mount of the bootloader store whatever its source, because an initrd's `/run` becomes the booted system's.
It SHALL warn where the initrd identity is embedded at a path under `/run`.

#### Scenario: The value is read in the initrd and gone after it

- **WHEN** a machine boots an initrd the boot loader wrote a bootloader-phase secret into, at a destination outside `/run`
- **THEN** a unit in the initrd reads the value
- **AND** the booted system holds it nowhere but on the boot partition, and the next switch succeeds

#### Scenario: An SSH host key named by its path on the host

- **WHEN** `boot.initrd.network.ssh.hostKeys` names a bootloader-phase secret's path as a string
- **THEN** evaluation fails, naming the destination and saying to give it one of its own

### Requirement: Specialisations share the bootloader-phase secrets

A configuration and each of its specialisations SHALL have the same bootloader-phase secrets, and evaluation SHALL refuse a difference naming the specialisation, because the boot entries of all of them are written from one store.

#### Scenario: A specialisation with another value

- **WHEN** a specialisation gives a bootloader-phase secret another source, or adds or drops one
- **THEN** evaluation fails naming the specialisation

#### Scenario: A specialisation that inherits them

- **WHEN** a specialisation changes nothing about them
- **THEN** evaluation does not refuse it

### Requirement: What a bootloader-phase entry cannot do is refused

Evaluation SHALL refuse `restartUnits` and `reloadUnits` on a bootloader-phase entry, and the phase in a container, and SHALL warn about those hooks on an initrd-phase entry.

#### Scenario: A hook that never runs

- **WHEN** a bootloader-phase entry names `restartUnits`
- **THEN** evaluation fails naming the entry

### Requirement: A value the boot loader copies is accepted as such

An entry marked `neededFor = "bootloader"` without `acceptUnencryptedBoot`, and any other entry with it, SHALL be refused, in the nix declarations, in `safix.toml` by both resolvers, and in a configuration's explicit imports and converted secrets.
A bootloader-phase entry whose path is outside its store SHALL be refused at evaluation.
`acceptUnencryptedBoot` SHALL be projected only where it is set.

#### Scenario: No acceptance

- **WHEN** a declaration sets the bootloader phase alone
- **THEN** it is refused, stating that the boot loader writes the value to the boot partition

#### Scenario: An acceptance on another phase

- **WHEN** a declaration sets `acceptUnencryptedBoot` with the activation phase
- **THEN** it is refused, stating which phase takes it

#### Scenario: A link outside the store

- **WHEN** a bootloader-phase entry sets a path of its own outside the store
- **THEN** evaluation fails naming the entry and the path

### Requirement: A boot loader source of a later phase is warned about

The NixOS module SHALL warn when `boot.initrd.secrets`, or a GRUB user's password file, names the path of an entry of another phase, naming the entry and `neededFor = "bootloader"`.

#### Scenario: An activation-phase source

- **WHEN** a configuration's `boot.initrd.secrets` names an activation-phase entry's path
- **THEN** evaluation warns that the value is missing on the first switch and late after a rotation

### Requirement: No installation reads a mapped store

`safix install` and every machine and user profile SHALL install a value from the repository alone, whatever `fallback` its entry declares, because an activation has no operator's session with a store.
An entry that rests on a fallback SHALL fail an installation as any entry without a value does.

#### Scenario: A host is rebuilt

- **WHEN** a host's profile selects an entry that declares `fallback` and holds no value
- **THEN** its installation fails as it does for an entry declaring none, and no store client is started
