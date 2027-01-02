## ADDED Requirements

### Requirement: Add one secret without editing declarations by hand

The command `safix add [USER] NAME` SHALL declare one entry in TOML or Nix and store a value as `set` does, generate it for `--type`, or leave it unset for `--no-value`.
It SHALL accept generator options and a named public output, a description, readers, machines, a rotation policy, an expiry date and a profile where the declaration format supports them.
It SHALL refuse a value on the command line, an existing name or an ambiguous edit.
It SHALL resolve the new declaration before asking for the value, preserve unrelated bytes and publish the declaration, policy and outputs together.

#### Scenario: A shared generated entry

- **WHEN** Alice adds a password with a length, a reader and a rotation policy
- **THEN** the declared reader can use the generated password and the entry is governed by that policy
- **AND** safix shows the next command

#### Scenario: The issuer sets a deadline

- **WHEN** Alice adds a secret with `--expires YYYY-MM-DD` in TOML or Nix
- **THEN** safix records the date and `check` reports the entry as expired from the start of that day in UTC
- **AND** a malformed or impossible date is refused before reading a value or changing the checkout

#### Scenario: An interactive run is cancelled

- **WHEN** the operator starts `safix add` on a terminal and declines the summary, interrupts a prompt or closes the terminal
- **THEN** the checkout and index remain unchanged

#### Scenario: A commit is refused

- **WHEN** Git refuses to commit the new secret
- **THEN** no new declaration, policy, value, signature or record remains staged or installed

#### Scenario: A Nix module cannot be edited safely

- **WHEN** safix cannot locate an unambiguous insertion point
- **THEN** it gives the operator the Nix lines and where to insert them without changing the module

#### Scenario: A generator needs temporary plaintext files

- **WHEN** a generator needs files but no memory-backed staging directory is available
- **THEN** safix refuses before changing the project unless the operator explicitly supplies `--allow-disk-staging`
- **AND** safix removes its staging directory on success or interruption

#### Scenario: Publication stops abruptly

- **WHEN** the writer dies during publication
- **THEN** `check` and `list` direct the operator to repeat the command
- **AND** readers warn but can still use entries that verify, without changing the checkout
- **AND** repeating the command restores the old state and retries, or completes the new state without asking for another value

#### Scenario: Someone edits the declaration during encryption

- **WHEN** another editor changes the tracked declaration before publication
- **THEN** safix refuses the addition without replacing or committing the other editor's work
