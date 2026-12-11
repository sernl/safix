## ADDED Requirements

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
