# onboarding Specification

## Purpose

Brings a project's existing plaintext secrets under safix custody: scaffolding declarations from the names in a dotenv file, importing its values one entry at a time, and removing the plaintext source only once custody is proven.

## Requirements

### Requirement: Import matches each source key to the entry delivered under that variable

`safix import` SHALL match a source key to the declared entry, in the selected profile, whose delivery variable is that key byte for byte.
It SHALL NOT derive an entry name from the key by any other rule, so that the variable `safix run` exports for an imported entry is the key it was imported from.

#### Scenario: A dotenv key reaches its entry and comes back under its own name

- **WHEN** `safix.toml` declares `DATABASE_URL` in the default profile and `.env` holds `DATABASE_URL=postgres://db`
- **AND** the operator runs `safix import .env` and then `safix run --only database_url -- printenv DATABASE_URL`
- **THEN** the entry `database_url` holds `postgres://db`
- **AND** the child prints `postgres://db` under the variable `DATABASE_URL`

#### Scenario: An overridden variable is matched by the override

- **WHEN** an entry declares `variable = "NodeEnv"` and the source holds `NodeEnv=production`
- **THEN** the value is imported into that entry

#### Scenario: An entry with no stored value is not a destination

- **WHEN** a source key matches an entry whose value is composed or extracted from another entry
- **THEN** the run refuses before writing anything, naming the key and the entry as derived

### Requirement: Import refuses what it cannot place before it writes anything

Before the first write, `safix import` SHALL read the whole source, match every key, judge the repository state, and refuse the run when any key matches no declaration, when a key is refused as a delivery variable, or when the importing person does not hold a matched entry.
`--only <key>...` SHALL narrow the run to the named keys.

#### Scenario: An undeclared key stops the run unwritten

- **WHEN** `.env` holds `API_KEY` and `STRIPE_KEY` and only `API_KEY` is declared
- **THEN** the run refuses naming `STRIPE_KEY` and the line it is on
- **AND** no entry is written and no commit is made
- **AND** the refusal names `--only API_KEY` and, where the declarations are a `safix.toml`, `--declare`

#### Scenario: Nix declarations are printed, never edited

- **WHEN** the declarations are Nix code and a source key is undeclared
- **THEN** the refusal prints the declaration that would cover it
- **AND** no Nix file is written

### Requirement: Undeclared keys may be declared into safix.toml in place

With `--declare`, and only where the declarations are a `safix.toml`, `safix import` SHALL add one declaration per undeclared key to the selected profile, preserving every existing byte of the file other than the inserted lines, regenerate `.sops.yaml`, and commit the two before writing any value.

#### Scenario: Comments and order survive the insertion

- **WHEN** `safix import .env --declare` adds `STRIPE_KEY` to a `safix.toml` holding comments and hand-chosen key order
- **THEN** the file afterwards differs from the file before only by the inserted declaration
- **AND** the declaration and the regenerated `.sops.yaml` land in one commit that precedes every value commit

#### Scenario: Declaring under Nix is refused

- **WHEN** `--declare` is given and the declarations are Nix code
- **THEN** the run refuses before reading the source's values, naming the declaration file switch as the alternative

### Requirement: Import never replaces a value an entry already holds

An entry that already holds a value SHALL be left untouched.
`safix import` SHALL decrypt that value with the importing person's identity and report whether it equals the source's value, without printing either.

#### Scenario: An equal value is reported as already held

- **WHEN** the entry already holds the same bytes the source holds
- **THEN** the entry is reported as already held and counts as accounted for

#### Scenario: A different value is kept and reported

- **WHEN** the entry already holds different bytes
- **THEN** the entry is left untouched and reported as differing, naming `safix set` as the way to replace it
- **AND** the source key does not count as accounted for

### Requirement: Each imported value takes the path set takes, one entry and one commit at a time

Every value SHALL be written through the same sequence, refusals and recipient check that `safix set` uses, with its own commit naming the entry and the source file's name and never the value.
With a vault declared that commit SHALL name neither, as every commit at the vault root does.
An interrupted run SHALL leave every finished entry committed and every unfinished one unwritten, and re-running the same import SHALL resume by reporting the finished entries as already held.

#### Scenario: A rerun after an interruption converges

- **WHEN** an import of five keys is interrupted after the second commit and then run again
- **THEN** the second run reports two entries as already held and imports the other three
- **AND** no entry is written twice

### Requirement: Import reads a dotenv file, a flat JSON object, or standard input

The source SHALL be a path to a dotenv file, a path to a JSON file holding one object whose values are all strings, or `-` for a dotenv stream on standard input.
A path ending in `.json` SHALL be read as JSON and any other as dotenv unless `--format` says otherwise.
A process environment SHALL NOT be a source.

#### Scenario: A stream leaves nothing on disk

- **WHEN** another tool's dotenv output is piped into `safix import -`
- **THEN** the values are imported without any plaintext file existing

#### Scenario: A nested JSON value is refused by key

- **WHEN** a JSON source holds an object or a number under a key
- **THEN** the run refuses naming that key and its type, and no value

### Requirement: The dotenv reader refuses ambiguity rather than choosing a reading

The reader SHALL accept blank lines, `#` comments, an optional `export ` prefix, keys matching `[A-Za-z_][A-Za-z0-9_]*`, and unquoted, single-quoted and double-quoted values, single- and double-quoted values spanning lines.
It SHALL refuse a `$` outside single quotes, a backslash escape other than `\"` and `\\` inside double quotes, a repeated key, an unterminated quote, and bytes that are not UTF-8, naming the line and the key.

#### Scenario: Interpolation is refused rather than expanded

- **WHEN** a line reads `URL="postgres://${USER}@db"`
- **THEN** the run refuses naming the line and `URL`, stating that dotenv tools disagree on interpolation
- **AND** nothing is read from the process environment

#### Scenario: A multi-line value survives byte for byte

- **WHEN** a single-quoted value spans three lines
- **THEN** the imported value is those three lines with their newlines, and nothing else

#### Scenario: A repeated key is refused

- **WHEN** a key appears on two lines
- **THEN** the run refuses naming both lines, because dotenv tools disagree on which one wins

### Requirement: No value leaves the import except toward its ciphertext

A source value SHALL reach only the encrypting tool's standard input and the in-memory comparison that verifies it.
It SHALL NOT appear in any output line, refusal, commit message, argument vector, environment variable or file written by the run.

#### Scenario: A refusal on a line holding a value names the line and the key only

- **WHEN** the reader refuses a line whose value contains a canary string
- **THEN** neither standard output, standard error, nor the repository afterwards contains the canary

### Requirement: Deleting the source is gated on every key being accounted for and verified

`--delete-source` SHALL remove the source only when every key in it is accounted for, as imported in this run or already held with equal bytes, or carrying an empty value.
Each entry SHALL be verified by decrypting the committed file with the importing person's identity and comparing its bytes to the source's; a SOPS file's recipients SHALL also match the declared audience.

#### Scenario: One unaccounted key keeps the whole file

- **WHEN** `--only API_KEY` narrows the run and the source also holds `STRIPE_KEY`
- **THEN** `API_KEY` is imported and the source is not deleted
- **AND** the run names `STRIPE_KEY` as the key still only in the source

#### Scenario: A failed verification keeps the file

- **WHEN** a committed entry decrypts to bytes other than the source's
- **THEN** the source is not deleted and the run refuses naming the entry and its file

#### Scenario: A value that differs in custody keeps the file

- **WHEN** an entry already held a different value
- **THEN** the source is not deleted, because the source's value would otherwise be lost

### Requirement: Deletion removes one unchanged regular file, after a confirmation

The source SHALL be deleted only when it is a regular file reached without following a symbolic link, its bytes and identity are those the run read, and the operator confirmed on a terminal or passed `--yes`.
Deletion SHALL unlink the file and SHALL NOT claim to erase its bytes from the storage.
`--delete-source` on standard input SHALL be refused.

#### Scenario: A source edited during the run is kept

- **WHEN** the source's bytes change between the read and the deletion
- **THEN** the source is not deleted and the run refuses, naming the file as changed since it was read

#### Scenario: No confirmation, no deletion

- **WHEN** `--delete-source` is given without `--yes` and standard input is not a terminal
- **THEN** every entry is imported and the source is retained, with the run naming `--yes`

#### Scenario: The output says what unlinking is not

- **WHEN** the source is deleted
- **THEN** the run states that the file was unlinked and not overwritten, and that copies in backups, editors' history and earlier disk blocks are outside what it removed

### Requirement: A source ever committed to git is disclosed as such

Whenever the source lies inside a git working tree, `safix import` and `safix init --from` SHALL report whether the path is tracked and how many reachable commits contain it, and for a committed source SHALL state that deleting it does not remove it from history or any clone, and that each of its values is to be replaced at its issuer and set again.

#### Scenario: A committed .env is named as disclosed

- **WHEN** `.env` was committed in an earlier commit and is imported with `--delete-source`
- **THEN** the run deletes the working file and states that the values remain in the history of every clone
- **AND** names, per imported entry, replacing the value at its issuer and `safix set` as the remedy

#### Scenario: An untracked, unignored source is noted

- **WHEN** the source sits inside the working tree, untracked and not ignored
- **THEN** the run notes that a later `git add` would commit it

### Requirement: init scaffolds safix.toml from a dotenv file's names alone

`safix init` SHALL write `safix.toml` at the repository root naming the project, one person with their recipient, and, with `--from <path>`, one declaration per key of that dotenv file in source order, held by that person.
It SHALL read the source's names only; no value SHALL appear in the file, the output or the commit.

#### Scenario: Names arrive, values do not

- **WHEN** `safix init --from .env` runs on a `.env` holding three assignments
- **THEN** `safix.toml` declares exactly those three variables under the default profile
- **AND** no byte of any value appears in `safix.toml`, in the output or in the commit

#### Scenario: A key that cannot be delivered is refused at init

- **WHEN** the source holds a key `run` would refuse to export, such as `LD_PRELOAD` or `SAFIX_ENTRY`, or a key that maps to no valid entry name
- **THEN** init refuses naming the key and its line, before writing anything

### Requirement: init leaves the repository ready for the first import

`safix init` SHALL take the person's recipient from their existing identity, or mint one through `keygen` when the machine has none, write `.sops.yaml` from the new declarations, and commit `safix.toml` and `.sops.yaml` together, so that `import` and then `run` follow with no other command.

#### Scenario: Three commands from a .env to a running process

- **WHEN** a person with no identity, in a git repository holding only `.env`, runs `safix init --from .env`, `safix import .env --delete-source --yes`, then `safix run --all -- env`
- **THEN** each command succeeds and the child sees every variable `.env` held
- **AND** `.env` no longer exists

#### Scenario: An existing identity is reused, never replaced

- **WHEN** the machine already holds an identity
- **THEN** init mints nothing and uses that identity's recipient

### Requirement: init refuses where declarations already exist

`safix init` SHALL refuse when `safix.toml` exists at the repository root or when the repository's flake already evaluates safix declarations, writing nothing.

#### Scenario: A second init is refused

- **WHEN** `safix init` runs in a repository that already has `safix.toml`
- **THEN** it refuses naming the file, and the file is byte-identical afterwards

### Requirement: init in a flake repository edits no Nix file

In a repository with a `flake.nix`, `safix init` SHALL write the same `safix.toml` and print the line that points the Nix surface at it, for a flake-parts flake and for a plain flake, and SHALL NOT write any `.nix` file.

#### Scenario: The flake is left to its owner

- **WHEN** `safix init` runs beside a `flake.nix`
- **THEN** every `.nix` file is byte-identical afterwards
- **AND** the output shows `flake.safix.declarationFile = ./safix.toml;` and the `mkVault` form that carries it
