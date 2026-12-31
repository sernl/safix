# signed-files Specification

## Purpose

Refuse an encrypted file, a rule about it or an installation that no trusted signer vouched for, wherever safix reads, builds or installs.

## Requirements

### Requirement: Signing is declared, and undeclared it changes nothing

A repository SHALL require signatures only where its declarations say so, in nix or in `safix.toml`.
Where they do not, every projection, file and output SHALL be byte for byte what it is without this capability.

#### Scenario: A repository that does not sign

- **WHEN** no signing is declared and any command runs
- **THEN** no statement is read or written, no signing tool is run, and the projections are unchanged

### Requirement: Every write to a covered file is signed

Where signing is required, a command writing an encrypted file, public output or entry record SHALL commit its changes with a declared signer's statement covering all of them.
A command that cannot sign SHALL refuse before it asks for or mints a value, and SHALL change nothing.
A statement SHALL name the entries the file holds, with opaque identities in a vault.
A newly declared entry with no value or records of its own SHALL NOT block reads or writes of its neighbours.

#### Scenario: A value is set

- **WHEN** a signer runs `safix set`
- **THEN** one commit holds the encrypted file, its records and a statement whose signature verifies

#### Scenario: The signing key is missing

- **WHEN** a person without a usable signing key runs `safix set`
- **THEN** the run refuses before asking for the value, and the tree and history are unchanged

### Requirement: First placement requires approval of readers

The first write of an entry to a file SHALL require approval for every reader other than the author, including readers of other entries in that file.
The command SHALL group grants by holder, show their keys and affected files before a single decision, and refuse unattended grants.

#### Scenario: A second entry in a shared file

- **WHEN** a signer writes a newly declared entry to a file already shared with a colleague
- **THEN** the command names the entry, colleague and file before asking to grant access

### Requirement: A writer never vouches for what it did not verify

A writer SHALL verify an existing file's statement first and refuse if it fails.
Only `safix sign <file>` SHALL sign such a file after showing its entries, readers, uncommitted changes, what changed it and differences from every signed tip.
It SHALL identify former signers and warn if signing restores an older version.
Adoption SHALL refuse missing or stale raw age audience records before signing anything.

#### Scenario: A neighbour was replaced

- **WHEN** someone without a signing key has replaced one value of a file and a signer sets another value in it
- **THEN** the run refuses, naming the file, and nothing is signed

### Requirement: Nothing is delivered from a file that does not verify

Every command that decrypts a value to print, deliver, send, compare or derive from it, and every read of a public output, SHALL verify the statement first, and SHALL refuse a file that is unsigned, differs from its statement, is at another path than it names, or is signed by a key that is no signer's or not allowed for its directory.

#### Scenario: An encrypted file is replaced

- **WHEN** a file is re-encrypted to the same recipients by someone who is no signer and committed
- **THEN** `run`, `env`, `get`, `view`, `sync`, `audit` and the secretspec endpoint refuse it before decrypting, and `check` reports it and exits non-zero

#### Scenario: Two signed files are exchanged

- **WHEN** a signed file and its statement are copied over those of another path
- **THEN** both readers and `check` refuse it

#### Scenario: Git merges a file as text

- **WHEN** a covered file results from a text merge
- **THEN** it does not verify, and the refusal names `safix merge`

### Requirement: A pull from a repository file needs separate confirmation

For a changed value pulled from a store file inside either repository, a signer SHALL confirm separately at a terminal after seeing its path and that its author is unverified.
A fallback from such a file SHALL be refused.

#### Scenario: A repository file supplies a changed value

- **WHEN** a pull reads a changed value from a file inside the vault without a terminal
- **THEN** the command refuses even if new recipients were approved

### Requirement: The keys of signers and recipients are signed

Each roster SHALL bind the repository identifier, signing keys, directory limits and recipients.
Its signer SHALL be unrestricted with the same key in that roster and in every parent.
Where the declarations differ from the trusted roster, every write to an affected file SHALL refuse until a signer has been shown the difference and signed a new roster.

#### Scenario: A recipient's key is changed by someone else

- **WHEN** someone who is no signer replaces a person's recipient in the declarations
- **THEN** no file is encrypted to the new key, and the refusal names the person and both keys

#### Scenario: An existing recipient is granted a file

- **WHEN** the declarations give a recipient of the roster a file they could not open
- **THEN** `safix fix` names the recipient and the file, and encrypts to them only once a signer has accepted it

### Requirement: Trust does not come from the repository

A clone SHALL keep trust beyond the reach of a push, establish it only by explicit consent and refuse removal of the signing declaration.
Without local trust, a run SHALL require `SAFIX_TRUSTED_ROSTER` to name the digest of the current roster or a verified ancestor.
This pin SHALL NOT override local trust.
`safix trust` SHALL show the identifier, digest, signing fingerprints, directory limits and recipients before asking.

#### Scenario: A new clone

- **WHEN** a person runs `safix run` in a fresh clone of a repository that requires signatures
- **THEN** the run refuses and names `safix trust`, which prints the signers' fingerprints and asks

#### Scenario: The declaration is removed

- **WHEN** a commit removes the signing declaration and the statements
- **THEN** a clone that has trusted the repository refuses every command that reads or writes a value

### Requirement: An older signed file is refused where a newer one was seen

A clone SHALL remember each statement's digest and serial per file and branch, accepting only that statement or a descendant unless `--allow-older` permits one invocation without lowering the record.
A historical statement SHALL count only when its parents are present and its serial is one above the highest parent, starting at one.
The record SHALL be shared by linked worktrees.
An entry returning to a file it left SHALL require a statement naming it there.

#### Scenario: Returning to a branch

- **WHEN** a feature branch has a newer statement than the default branch and the person switches back
- **THEN** the earlier version is accepted on the default branch unless that branch itself has seen a newer version, and a first encounter with the older version there prints a note

#### Scenario: An old version is restored

- **WHEN** a file and its statement are put back to an earlier signed state and a clone that had the later one pulls them
- **THEN** its commands refuse the file and say that a newer version was seen

### Requirement: History checks follow the checkout

A detached checkout SHALL check its own remembered versions and refuse versions superseded on another branch unless at the exact tip of a local branch remembering that version.
A vault submodule SHALL follow the branch of the repository that pins it.
A shallow clone SHALL warn about missing history and parents.

#### Scenario: Replacing the file in a detached checkout

- **WHEN** a detached checkout sees a statement unrelated to the one it previously accepted for the same file
- **THEN** safix refuses the file

### Requirement: Roster history survives branch changes

The roster SHALL descend from the one remembered on this branch.
The clone SHALL retain its newest roster across branches.
Accepting an older roster on a new branch or rolling back a known branch SHALL require `--allow-older` and a known ancestor, without resetting either record.

#### Scenario: A branch predates a removal

- **WHEN** a new branch starts before a signer was removed and that signer adds a signed value there
- **THEN** the clone refuses its older roster before delivering the value

### Requirement: Parallel rosters respect removals

A parallel line SHALL share an ancestor with the newest roster.
Every step outside their shared history SHALL be signed by a key still authorized to change the newest roster.
On an unfamiliar branch a parallel roster SHALL NOT restore a removed signing key or recipient.

#### Scenario: A parallel roster keeps a removed reader

- **WHEN** the first checkout of a parallel branch presents a roster still listing a removed reader
- **THEN** safix refuses that roster even with `--allow-older`

### Requirement: A profile is not built from a file that does not verify

Where signatures are required, building a manifest for NixOS, home-manager, nix-darwin or Finix SHALL verify every document it names against the declared signers, in every installation phase, and SHALL fail otherwise.
Evaluation SHALL refuse a configuration that turns the validation off.

#### Scenario: A vault's file is replaced

- **WHEN** a file of a separate vault repository is replaced and its lock entry updated
- **THEN** `nixos-rebuild` fails while building, naming the file, and the running system keeps its values

### Requirement: A machine without Nix verifies what is deployed to it

Where signatures are required, the installer SHALL verify every file of a bundle against the signers the machine itself trusts, at every installation and every boot, before it decrypts anything, and SHALL refuse files older than those it installed before unless a person asked for a rollback on the machine.

#### Scenario: A replaced file is deployed

- **WHEN** a bundle holds a file that no signer the machine trusts has signed
- **THEN** nothing of the bundle is installed, the previous values stay, and the refusal names the file

#### Scenario: The bundle names its own signers

- **WHEN** a bundle is made from declarations that add another signer, and the machine was not told
- **THEN** the machine refuses it unless a signer it trusts signed the roster that adds them

### Requirement: What a machine without Nix installs is signed

Where signatures are required, the whole manifest of a machine that Nix does not build SHALL be covered by a statement naming that machine, and the installer SHALL refuse a manifest that differs from it, names another machine or is older than the last it installed.
A command that signs a changed plan SHALL show the difference and ask, and SHALL refuse without a terminal.

#### Scenario: A template is added by someone who is no signer

- **WHEN** a commit adds a template that writes `/etc/cron.d/x`, and the machine updates from its clone
- **THEN** the machine refuses the plan before writing or decrypting anything, and `safix check` reports it

#### Scenario: A signer deploys a changed plan

- **WHEN** a signer runs `safix deploy` after someone else changed what the machine installs
- **THEN** the changed paths, templates, units and commands are shown, and nothing is signed or sent until the signer accepts them

### Requirement: Commands use approved declaration rules

Where signatures are required, safix SHALL sign the effective rules for delivery, generation, rotation, mapping, hooks and policy in a record at the declaration root.
Adoption SHALL show and sign those rules.
The record SHALL follow the same ancestry checks as file statements.

#### Scenario: An adopted repository has no declaration record

- **WHEN** the declaration record is absent
- **THEN** commands that need it refuse, and if reachable history or local trust has seen one, safix names a commit to restore it from
- **AND** only when neither has seen one, `safix sign --declarations` offers the complete first record for review, warning in the question if the clone is shallow

### Requirement: Changed rules require an unrestricted signer

Before acting on any rule, a command SHALL compare it with the signed record, including removals, and show any difference with control characters escaped.
Only an unrestricted signer at a terminal MAY approve a changed rule.
`safix sign --declarations` SHALL offer all changed rules for review, and `safix check` SHALL report all differences without requesting approval.
An edit made by safix SHALL commit any changed approval with the edit.

#### Scenario: Someone changes a store destination

- **WHEN** an unattended sync selects a mapping whose destination differs from the signed one
- **THEN** safix refuses before contacting the store and names the previous and proposed destinations

#### Scenario: Someone changes a generator

- **WHEN** a generator changes without approval and a reader gets a previously signed value without generating anything
- **THEN** the read succeeds but generating a new value requires approval

#### Scenario: Branches change the same rule

- **WHEN** two branches change the same rule differently and the source conflict is resolved
- **THEN** `safix merge` requires approval of the resolution and signs it with both parent digests

### Requirement: check verifies signatures without an identity

`safix check` SHALL verify every covered file and the roster without decrypting anything, and SHALL exit non-zero for any that does not hold.
A valid signed raw age record matching the ciphertext and declared audience SHALL suffice for the recipient check.

#### Scenario: CI guards a branch

- **WHEN** CI without an identity runs `safix check` with `SAFIX_TRUSTED_ROSTER` set on a branch that replaces a file
- **THEN** the check fails and names the file
