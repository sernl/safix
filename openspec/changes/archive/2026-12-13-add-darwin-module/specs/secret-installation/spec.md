## MODIFIED Requirements

### Requirement: The secret store is never swappable

On linux the system-scope store SHALL be ramfs by default, and tmpfs mounted with `noswap` where tmpfs is requested.
Where the kernel rejects `noswap` as an invalid argument, the installer SHALL mount ramfs instead, say so, and SHALL NOT mount a tmpfs without `noswap`.
Any other mount failure SHALL be refused, naming the filesystem and the path.
An existing store SHALL be reused only when the mount point is itself a mount whose type and options satisfy this requirement, as read from the mount table, and otherwise a store SHALL be mounted.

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

## ADDED Requirements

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

A nix-darwin configuration declaring an entry needed before user creation SHALL fail evaluation with this package's own message, because nix-darwin sets no user password from a file and nothing would read it.

#### Scenario: neededForUsers is refused by name

- **WHEN** a nix-darwin configuration resolves an entry with `neededForUsers` set
- **THEN** evaluation fails naming the entry and stating why the option has no use there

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
