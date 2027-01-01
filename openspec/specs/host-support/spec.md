# host-support Specification

## Purpose

Give NixOS, nix-darwin, home-manager, System Manager, plain Linux and plain macOS the same features, with or without Nix on the machine.

## Requirements

### Requirement: A capability is available on every supported kind of machine

A capability of safix SHALL work on NixOS, Finix, macOS with and without nix-darwin, any Linux with home-manager or System Manager, and Linux with systemd or OpenRC without Nix.
Where the operating system has no counterpart, the refusal SHALL name what is missing, and the documentation SHALL list it.
No refusal SHALL be given only because a project declares in `safix.toml`, except for the clan bridge.

#### Scenario: A project without Nix uses every verb

- **WHEN** each verb runs in a `safix.toml` project on a machine with no `nix` command
- **THEN** none refuses with `safix::needs_nix` but the clan bridge

### Requirement: safix.toml declares every subject and what a machine installs

`safix.toml` SHALL declare machines, services, groups, organizations, silo sets, per-host and per-tag overrides, a vault, hooks and script generators, and for a machine its paths, units, templates and conversions.
Both resolvers SHALL give one projection for one file.

#### Scenario: A value is granted to a service

- **WHEN** a declaration's `shared_with` names a service that runs on a machine
- **THEN** the file is encrypted to that machine, and its bundle installs the value under the service's user and group

### Requirement: A machine without Nix installs its values and keeps them over a restart

`safix bundle` SHALL write a machine's manifest and ciphertext without an identity and without a plaintext value.
`safix deploy` SHALL install it on another machine over `ssh`, and `safix host update` on the machine itself.
After `safix host setup`, the current bundle SHALL be installed at every boot before ordinary services, into a machine store that is never written to a disk or, on Linux, to swap.

#### Scenario: A machine has no ssh-to-age

- **WHEN** the declared recipient is its `ssh-ed25519` or `ssh-rsa` public host key
- **THEN** safix offers the private key directly to age and sops
- **AND** if conversion to an age recipient is required instead, the refusal names `ssh-to-age` and the alternative of declaring the SSH line and running `safix fix`

#### Scenario: A server restarts

- **WHEN** a Debian server that has been set up and deployed to restarts with nobody signed in
- **THEN** a service ordered after the installation reads its value from `/run/safix`

#### Scenario: A deployment fails

- **WHEN** a bundle's value cannot be decrypted with the machine's identity
- **THEN** the deployment exits non-zero, the previous values stay in place, and the next boot installs the previous bundle

#### Scenario: Setup is undone

- **WHEN** `safix host remove` runs
- **THEN** every file and unit that setup wrote except the generated identity is gone, the store is unmounted, and nothing else has changed
- **AND** the preview and successful completion name the retained identity, its power to decrypt the machine's values and how to delete it

### Requirement: Stores and boot images keep their guarantees without Nix

At user scope Linux SHALL require tmpfs or ramfs under `XDG_RUNTIME_DIR` and warn about swap not known to be encrypted.
On macOS a user store SHALL require an administrator-mounted private tmpfs or explicit consent to disk storage.
An initrd SHALL include only a separate, explicitly accepted age identity, verified against all documents for that phase before inclusion.

#### Scenario: A Mac has no store for the person

- **WHEN** `safix host setup --user` runs and no administrator has mounted a store for that person
- **THEN** it refuses, names the command an administrator runs, and writes nothing

#### Scenario: A value cannot be opened in the initrd

- **WHEN** the identity in the boot image is wrong, a document is damaged or a tool is missing
- **THEN** the machine goes on booting without the value and logs the failure

### Requirement: Script generators run without Nix in the same confinement

Without Nix, a script generator SHALL run with the commands it declares, resolved before anything is minted, in the sandbox used with Nix.
It SHALL NOT be able to read a home directory or an identity, write outside its staging root, or reach the network unless granted.

#### Scenario: A declared command is missing

- **WHEN** a script declares a command the machine does not have
- **THEN** the run refuses before anything is minted and names it

### Requirement: Verbs that edit declarations edit safix.toml

`adduser`, `enroll`, `group` and `rotation` SHALL edit a `safix.toml` where the project declares in one, SHALL leave every other byte of it unchanged, and SHALL commit it with the policy that follows.

#### Scenario: A person joins a group

- **WHEN** `safix group add oncall bob` runs in a `safix.toml` project
- **THEN** the member is added, comments and order are unchanged, and `.sops.yaml` is regenerated in the same commit

### Requirement: Deploy several standalone machines safely

Both project formats SHALL accept an optional SSH destination per machine and signed projects SHALL authenticate that rule.
Deploy SHALL accept ordered names or select eligible machines by name order, optionally by tag, explaining exclusions.
A single explicit address SHALL override the declared destination for one named target only.

#### Scenario: A mixed project

- **WHEN** the operator deploys all machines
- **THEN** pending, unaddressed and NixOS, nix-darwin or System Manager machines are named and skipped

#### Scenario: A preview finds a changed plan

- **WHEN** the operator requests a dry run
- **THEN** the proposed outputs and differences needing approval are shown without signing or connecting

#### Scenario: A signer reviews a fleet

- **WHEN** several machines need new plans
- **THEN** one prompt covers all changes and all bundles must pass verification before any transfer

#### Scenario: A first installation fails

- **WHEN** the first reachable machine refuses its bundle
- **THEN** no other transfer starts, even with keep-going
- **AND** only with keep-going may a connection failure advance to another first machine

#### Scenario: A later transfer fails

- **WHEN** the first transfer succeeded and a later one fails
- **THEN** transfers already running finish and new ones only start with keep-going
- **AND** at most the requested number run at once, defaulting to four
- **AND** an interrupt stops new transfers regardless of keep-going
- **AND** the command reports machine outcomes and totals in prose or JSON and exits unsuccessfully

#### Scenario: A single target needs a second factor

- **WHEN** exactly one target is selected
- **THEN** SSH can ask for credentials in the foreground and messages appear as they arrive
- **AND** several targets instead require noninteractive authentication or existing shared connections

#### Scenario: A connection goes silent

- **WHEN** a new SSH connection stops responding during installation
- **THEN** keepalive checks end the wait and the summary identifies the unacknowledged machine separately from refusals
- **AND** the operator is told to check host status before retrying
