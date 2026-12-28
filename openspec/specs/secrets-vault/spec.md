# secrets-vault Specification

## Purpose
Where the secrets vault lives when it is a separate repository from the one declaring users and the catalogue: the two-root model the command-line runtime carries, what lands at which root, how a write spanning both roots lands safely, and how every vault-rooted name is made opaque so a vault host or a vault-only reader learns none of it.

## Requirements

### Requirement: The vault is declared as an optional, naming-keyed root

`flake.safix.vault` SHALL be typed `nullOr (submodule { root; namingKey; })` and SHALL default to `null`.
`root` SHALL be a path; every audience file's `sopsFile` SHALL resolve rooted at it when the vault is set, and rooted at the declaring flake's own source when it is not.
`namingKey` SHALL be a string of at least 64 lowercase hexadecimal characters, minted by the operator once per vault.

#### Scenario: No vault declared

- **WHEN** a consumer sets no value for `flake.safix.vault`
- **THEN** every audience file resolves exactly where it resolves today, rooted at the declaring flake's own source
- **AND** every physical name is exactly today's readable name

#### Scenario: A vault declared

- **WHEN** a consumer sets `flake.safix.vault` to a `root` and a well-formed `namingKey`
- **THEN** every audience file resolves rooted at that `root` instead
- **AND** the physical name under that root is opaque rather than the readable relative name the audience would derive without a vault, per "Every vault-rooted name is opaque" below

### Requirement: A vault without a well-formed naming key is refused

Evaluation SHALL refuse a declared vault whose `namingKey` is absent, shorter than 64 characters, or contains a character outside `[0-9a-f]`, before resolving any path.
The refusal SHALL name the option and state the requirement the supplied value fails.

#### Scenario: No naming key

- **WHEN** `flake.safix.vault.root` is set and `namingKey` is not
- **THEN** evaluation refuses, naming `flake.safix.vault.namingKey` and stating that a vault requires one

#### Scenario: A naming key shorter than 64 characters

- **WHEN** `namingKey` is a hexadecimal string of fewer than 64 characters
- **THEN** evaluation refuses, naming the option and stating the minimum length

#### Scenario: A naming key containing a non-hexadecimal character

- **WHEN** `namingKey` contains a character outside `[0-9a-f]`
- **THEN** evaluation refuses, naming the option and stating the required alphabet

#### Scenario: A well-formed naming key is accepted

- **WHEN** `namingKey` is at least 64 characters, every one of them in `[0-9a-f]`
- **THEN** evaluation proceeds and every vault-rooted name is derived from it

### Requirement: The runtime resolves two independent repository roots

The command-line runtime SHALL resolve a declaration root, from the repository it runs inside, and a vault root, named by the operator, independently of each other.
Where no vault is declared, the vault root SHALL equal the declaration root.

#### Scenario: Single-repo default

- **WHEN** `flake.safix.vault` is unset and the operator names no vault root
- **THEN** the runtime resolves one root for both declarations and ciphertext, exactly as today

#### Scenario: A vault declared and a root named

- **WHEN** `flake.safix.vault` is set and the operator names a vault root matching its `root`
- **THEN** the runtime resolves two roots, and every operation reads and writes each artifact at the root that governs it

#### Scenario: Declared in nix, unnamed at the command line

- **WHEN** `flake.safix.vault` is set and the operator names no vault root
- **THEN** the runtime refuses before evaluating or writing anything, naming the option and the environment variable that supplies the root

#### Scenario: Named at the command line, undeclared in nix

- **WHEN** the operator names a vault root and `flake.safix.vault` is unset
- **THEN** the runtime refuses, naming the option that must be declared or the environment variable that must be unset

### Requirement: The vault root is a git repository

The vault root SHALL be the top level of a git repository.
The command SHALL refuse before writing anything when it is not.

#### Scenario: A vault that is a repository

- **WHEN** the named vault root is the top level of a git repository
- **THEN** every operation proceeds exactly as it does against the declaration root today

#### Scenario: A vault directory that is not a repository

- **WHEN** the named vault root holds no git repository
- **THEN** the runtime refuses before writing anything, naming the path and stating that it must be a git repository's top level

#### Scenario: A vault root that is a subdirectory of some other repository

- **WHEN** the named vault root is inside a git repository but is not that repository's top level
- **THEN** the runtime refuses, naming the path found by git and the path named by the operator, and stating that the two must agree

### Requirement: Every vault-rooted name is opaque

When a vault is declared, every ciphertext document, public output, generator definition record, and in-document key name the vault holds SHALL be derived from the naming key, a use-specific tag, and the corresponding logical name, rather than from the logical name alone.
No vault-rooted physical name or directory listing SHALL disclose an audience's membership, a secret's name, or a definition record's owner.

#### Scenario: A ciphertext document's name is opaque

- **WHEN** a secret's audience resolves to a file in vault mode
- **THEN** the file's name is a hash of the naming key and the audience's readable identity, not the audience's members or their count
- **AND** the file sits one level under the vault's ciphertext prefix, never nested in an audience-named directory

#### Scenario: A public output's path is opaque

- **WHEN** a public output resolves to a path in vault mode
- **THEN** the path is a hash of the naming key and the output's readable identity, held as a single file rather than a `<name>/value` directory

#### Scenario: A definition record's path is opaque

- **WHEN** a generator's definition record resolves to a path in vault mode
- **THEN** the path is a hash of the naming key and the record's readable owner-or-audience identity, one level under the vault's state prefix

#### Scenario: A document's key name is opaque

- **WHEN** a secret's value is written into a vault-mode document
- **THEN** the top-level key it is stored under is a hash of the naming key, the document's readable identity, and the secret's readable name
- **AND** this holds whether or not the entry declares a custom key name

#### Scenario: The vault's own buckets are not configurable

- **WHEN** the vault's layout is inspected
- **THEN** its ciphertext, public and state buckets sit flat at the vault root under fixed names
- **AND** they are independent of every declaration-side storage root, because the vault is a dedicated repository whose root is its own

#### Scenario: No vault, no opacity

- **WHEN** no vault is declared
- **THEN** every ciphertext document, public output, definition record, and in-document key resolves to its readable name under its configured storage root

### Requirement: A vault-rooted name derives from the root-relative logical name

The logical name a derivation consumes SHALL be the entry's name relative to its configured storage root, never the root-prefixed name, so that a vault-rooted name is a function of the entry's identity and not of the readable tree's spelling.

#### Scenario: Renaming a readable root does not rename a vault name

- **WHEN** a storage root is changed and a vault is declared
- **THEN** every opaque file name, public leaf, definition record and in-document key is unchanged
- **AND** the change costs no decryption, because the derivation's input never carried the root

#### Scenario: The tags remain the separator between the uses

- **WHEN** two entries in different trees share one root-relative readable identity
- **THEN** their opaque names differ
- **AND** the use-specific tag is what distinguishes them, so it carries the separation on its own once the root is no longer part of the input

### Requirement: What lands at the vault root and what stays at the declaration root

The runtime SHALL write catalogue, user, and group declarations, and every scaffold it generates for them, at the declaration root.
It SHALL write ciphertext, generated public values, and generator definition records at the vault root, under the opaque names the requirement "Every vault-rooted name is opaque" derives.
The recipient policy SHALL NOT be written at the vault root; see "The recipient policy stays at the declaration root" below.

#### Scenario: A new user's scaffold lands at the declaration root

- **WHEN** an operator scaffolds a new user
- **THEN** the generated declaration file is written, staged, and committed at the declaration root

#### Scenario: A newly set secret's ciphertext lands at the vault root

- **WHEN** an operator sets a secret's value
- **THEN** the encrypted document is written, staged, and committed at the vault root, under its opaque name
- **AND** nothing is written at the declaration root for that operation

### Requirement: Commit authorship is read from the declaration root

Git authorship for every commit the runtime makes SHALL be read from the declaration root, regardless of which root the commit's content lands in.

#### Scenario: Authorship is always the declaration root's

- **WHEN** a commit lands at the vault root
- **THEN** the identity that authors it is resolved from the declaration root's git configuration, not the vault's

### Requirement: The recipient policy stays at the declaration root

`.sops.yaml` SHALL be committed at the declaration root whether or not a vault is declared.
For a command that needs creation rules to reach a vault-rooted document, the runtime SHALL render a disposable copy of the rules into the vault working tree, pass it to the encrypting backend explicitly, and never commit it.

#### Scenario: The committed policy is unmoved by a vault

- **WHEN** a vault is declared
- **THEN** `.sops.yaml` is written, read, and drift-checked at the declaration root exactly as it is with no vault declared

#### Scenario: Creation rules for a vault-rooted document are rendered to a scratch file

- **WHEN** a value is set for the first time or a file's recipients are re-wrapped, against a vault-rooted document
- **THEN** the runtime renders that document's creation rules into a file inside the vault working tree and passes it to the encrypting backend explicitly, naming no anchor and no audience in prose

#### Scenario: The scratch rules file is never committed

- **WHEN** the scratch rules file exists at any point during a run
- **THEN** the vault's own `.gitignore` covers its name, so it cannot be staged even if a run ends between writing it and sweeping it

#### Scenario: The scratch rules file is swept on every exit path

- **WHEN** a run that rendered the scratch rules file ends, by return, by error, by panic, or by signal
- **THEN** the file is removed

#### Scenario: Reading and setting a value need no rules

- **WHEN** a value is decrypted or set into an already-encrypted vault-rooted document
- **THEN** the operation proceeds with no scratch rules file rendered

### Requirement: A write spanning both roots commits the vault first

Where one operation writes to both roots, the vault root's commit SHALL land before the declaration root's commit.
The declaration root's commit SHALL name the vault commit it follows.

#### Scenario: A single-root operation commits once

- **WHEN** an operation writes to only one root
- **THEN** exactly one commit lands, at that root

#### Scenario: A two-root operation commits vault, then declaration

- **WHEN** an operation writes to both roots
- **THEN** the vault root's commit lands first
- **AND** the declaration root's commit lands second and names the vault commit's identifier

#### Scenario: The order is stated as a safety property, not a convention

- **WHEN** the reason for vault-first ordering is documented
- **THEN** it states that the declaring flake must never claim a custody grant the vault's committed policy has not yet been re-wrapped for, and that the reverse — a vault ahead of a declaration that has not landed — is inert rather than a custody gap

### Requirement: Both roots are checked clean before either is written

Before any file is written, the runtime SHALL confirm that neither root is mid a git operation, holds unresolved conflict entries on a path the operation will touch, or already has uncommitted changes on that path.
It SHALL refuse, naming which root and why, before writing to either.

#### Scenario: The vault is dirty

- **WHEN** the vault root fails the cleanliness check and the declaration root would pass it
- **THEN** the runtime refuses naming the vault root and the reason
- **AND** nothing is written at either root

#### Scenario: The declaration root is dirty

- **WHEN** the declaration root fails the cleanliness check and the vault root would pass it
- **THEN** the runtime refuses naming the declaration root and the reason
- **AND** nothing is written at either root

#### Scenario: Both are clean

- **WHEN** both roots pass the cleanliness check
- **THEN** writing proceeds in the order this capability states

### Requirement: A vault commit that lands without its declaration commit is safe to re-run

When the vault root's commit has landed and the declaration root's commit has not, the runtime SHALL report which root is ahead, name the vault commit, and state that re-running the same command completes the operation without repeating the vault write.

#### Scenario: The declaration commit fails after the vault commit lands

- **WHEN** an operation's vault-root commit succeeds and its declaration-root commit then fails
- **THEN** the runtime reports the vault commit's identifier and the files still pending at the declaration root
- **AND** the report states that re-running the command is the remedy

#### Scenario: Re-running completes the operation without repeating the vault write

- **WHEN** the same command is run again after the state in the prior scenario
- **THEN** the vault-root write reproduces identical content and stages nothing new, so no second vault commit is made
- **AND** the declaration-root commit proceeds and completes the operation

### Requirement: A vault commit discloses the lock bump it requires

After a command commits to the vault root, the runtime SHALL state that the change is not visible to any consuming build until the declaring flake's lock entry for the vault is updated.
It SHALL name the update command when it can determine which flake input the vault root corresponds to.

#### Scenario: The disclosure follows every vault-root commit

- **WHEN** a command commits to the vault root
- **THEN** its output states that a lock update is required before a consuming build sees the change

#### Scenario: The input name is determined

- **WHEN** the declaring flake's lock file names exactly one input whose locked source matches the vault root
- **THEN** the disclosure names that input and the exact command that updates it

#### Scenario: The input name cannot be determined

- **WHEN** the declaring flake's lock file names no input matching the vault root, or names more than one
- **THEN** the disclosure still states that a lock update is required, in terms general enough to remain true, without naming an input it cannot identify

### Requirement: What an opaque vault still reveals

The documentation of this capability SHALL state, rather than omit, what an opaque vault continues to disclose to its host and to a reader holding only the vault.

#### Scenario: Counts and sizes are unchanged

- **WHEN** the residuals are read
- **THEN** they state that the number of documents, the number of keys per document, and each leaf's ciphertext length are visible exactly as they are without a vault

#### Scenario: Recipient public keys are visible

- **WHEN** the residuals are read
- **THEN** they state that each document's age recipient public keys are visible in the clear, because hiding them is a stated non-goal

#### Scenario: The naming key is visible to anyone who can evaluate the declarations

- **WHEN** the residuals are read
- **THEN** they state that the naming key is an evaluation-time value in the declaring flake, so it — and therefore every name it derives — is visible to every local user of a machine that has the declaring flake in its nix store
- **AND** they state that opacity holds only against the vault host and a reader holding only the vault

### Requirement: A vault root named through a link is refused

A vault root named by `SAFIX_VAULT_ROOT` SHALL be refused with `safix::storage_path_unwalkable`, before anything is evaluated against the vault or written, when any component of the name is a symbolic link, naming the root as given, the link, and the path it resolves to.
A vault root named without a link SHALL be taken in its canonical form, so every path under it has one naming.
An empty `SAFIX_VAULT_ROOT` SHALL count as unset.

#### Scenario: A vault root named through a link is refused

- **WHEN** a vault is declared and `SAFIX_VAULT_ROOT` names its working tree through a symbolic link, as `/tmp/vault` does on macOS where it resolves to `/private/tmp/vault`
- **THEN** `list`, `get`, `set` and `check` exit non-zero with `safix::storage_path_unwalkable`, naming the root as given, the link, and the resolved path, and telling the operator to set `SAFIX_VAULT_ROOT` to that path
- **AND** neither the vault nor the declaration repository changes, and no value appears in the output

#### Scenario: The resolved path is accepted

- **WHEN** `SAFIX_VAULT_ROOT` names the same working tree by its resolved path
- **THEN** the vault root resolves as it does for any top-level repository

#### Scenario: A link inside the vault is still refused

- **WHEN** `SAFIX_VAULT_ROOT` names the vault without a link and the vault's `secrets` or `secrets/safix` is a link out of it
- **THEN** reads and writes through it are refused as the requirement "No verb reads or writes a stored path through a link or inside .git" says

### Requirement: Every projection names a vault document the same way

With a vault declared, `placements`, `audiences` and `governedFiles` SHALL name each ciphertext document by the one opaque name it has at the vault root.
Every document a placement names SHALL have an entry in `audiences`, holding the recipients its data key is wrapped for.
With no vault declared, no projection SHALL differ from what it is without this requirement.

#### Scenario: A value is written into a vault

- **WHEN** a vault is declared and `safix set`, `safix generate`, `safix rotate` or a `safix migrate` plan into declared entries writes a value
- **THEN** the document is wrapped to the audience the declarations give the entry, and committed at the vault root

#### Scenario: A recipient changes under a vault

- **WHEN** a person's recipients change and a vault document is still wrapped to the previous ones
- **THEN** `safix check` reports `safix::check::recipient_drift` for that document's opaque name
- **AND** `safix set` into it refuses with `safix::recipient_drift`
- **AND** `safix fix` re-wraps it to the declared audience, after which `check` reports no drift

#### Scenario: A key is enrolled under a vault

- **WHEN** `safix enroll` adds a recipient to a person whose documents are in a vault
- **THEN** those documents are re-wrapped to it, the vault commit lands before the declaration commit, and the proof opens one of them with the enrolled key alone

#### Scenario: An existing vault is read unchanged

- **WHEN** a vault written by an earlier release is used
- **THEN** no document, key, public output or record in it is renamed or has to be moved

### Requirement: A shared copy left in another vault document is attributed

`safix check` SHALL report a copy of a shared entry left in a vault document other than the one its audience reads as it reports one without a vault, naming the entry, the document, the key there, and who outside the audience can open it.

#### Scenario: A carrier is dropped from a shared entry

- **WHEN** a person stops carrying a shared entry and the document the entry leaves is still governed
- **THEN** `safix check` reports `safix::check::shared_stray_revocation` naming the entry and that person
- **AND** the copy is not also reported as `safix::check::unclaimed_value`

### Requirement: A move drops no value

`safix fix` and `safix fix --vault-rollback` SHALL refuse with `safix::vault_relocation_unclaimed`, before writing anything, when a document they would move holds a value under a key no declaration claims, naming every such document and key and no value.

#### Scenario: A leftover value sits in a readable document

- **WHEN** a readable-layout document holds a value no declaration claims and a vault is adopted
- **THEN** `safix fix` refuses naming the document and the key
- **AND** no document moves, and the policy is not rewritten

### Requirement: A move into a document that exists finishes or names what differs

Where a move's destination already exists, `safix fix`, in either direction, SHALL write into it the values it lacks and SHALL remove the source once every value in it is at the destination.
When a name's two values, or the two copies of a public output or definition record, differ, the run SHALL refuse with `safix::vault_relocation_conflict` before writing anything, naming both places of every such pair and no value.

#### Scenario: Both sides hold a stamp record

- **WHEN** the two values agree and each side has a stamp record
- **THEN** the destination's keeps the earlier creation and the later update

#### Scenario: A value was set in the vault before the move

- **WHEN** a vault is declared, `safix set` writes one entry into it, and `safix fix` runs while the person's readable document still holds others
- **THEN** the vault's document holds all of them and the readable one is gone
- **AND** `safix check` reports no pending move

#### Scenario: The two sides disagree

- **WHEN** one entry holds one value in the readable document and another in the vault's
- **THEN** `safix fix` refuses naming both, and neither document nor the policy changes

### Requirement: A naming key is rotated by leaving the vault and entering it again

With no commit in between, `safix fix --vault-rollback` under the old key followed by `safix fix` under a new one SHALL leave every value, public output and record in the vault under the new key's names, no document, public output or record under an old name, and none at the declaration root.

#### Scenario: The key is rotated

- **WHEN** the rollback runs under the old key, the declaration's key is replaced, `safix fix` runs, and both repositories are committed
- **THEN** every entry reads as it did, `safix check` reports no drift, and no file in the vault keeps its name
- **AND** no readable document name is in the declaring repository's new commit

### Requirement: A name with no value does not stop a move into or out of a vault

`safix fix` and `safix fix --vault-rollback` SHALL move the values a document holds, and SHALL leave out a declared name for which the document has no key.
A key that is present and does not decrypt SHALL still refuse the move.

#### Scenario: A declared entry was never set

- **WHEN** a readable-layout document holds two of the three names declared in it and a vault is adopted
- **THEN** `safix fix` moves the two values and removes the readable document
- **AND** `safix set` writes the third into the vault's document afterwards

### Requirement: A commit at the vault root names nothing it wrote

With a vault declared, the message of a commit the runtime makes at the vault root SHALL name no person, entry, mapping, card, source file or audience.
The run's own output SHALL still say what was written.

#### Scenario: A value is set in a vault

- **WHEN** `safix set alice db-password` commits at the vault root
- **THEN** the commit's message holds neither `alice` nor `db-password`

#### Scenario: No vault is declared

- **WHEN** the same command runs with no vault declared
- **THEN** the commit's message names the entry and the person
