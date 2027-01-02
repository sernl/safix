---
title: "Command reference"
---

## What this page is for

This page lists every `safix` subcommand, the options every subcommand takes, and what holds for all of them: how a run finds its declarations, which person it acts for, how it exits and which refusals any of them can raise.
Each subcommand is described on the page for its group, linked from the table below.

`safix -h` prints the same list, and `safix <subcommand> -h` prints one subcommand's own help.
Help asked for with `-h`, `--help` or `safix help` is printed on standard output and exits 0, so `safix -h | less` pages it.
A bare `safix` suggests one next step on standard error and exits 1 without evaluating the project or reading a key.
Refusal codes are listed in [Refusal codes](refusals.md), variables in [Environment variables](environment.md), and the documents `--json` prints in [JSON output](json-output.md).

## How a subcommand is described

Each subcommand's section opens with its synopsis and what it does, then has the same four parts.
Options lists every flag the subcommand accepts.
What it writes names the files it changes and whether it commits them.
Exit status gives the status of each outcome where it differs from [the common one](#exit-status).
Refusals lists the codes particular to the subcommand; the ones [every subcommand can raise](#refusals-every-subcommand-can-raise) are not repeated.

## The subcommands

`safix -h` groups these commands by task, starting with everyday use.
`provider` and `install` come last because programs run them: secretspec starts the bare `provider` endpoint and an activation runs `install`.

| Subcommand | What it does | Needs a terminal |
| --- | --- | --- |
| [`init`](cli/writing-values.md#init) | Declares a project in `safix.toml` | No; it confirms on standard input unless `--yes` |
| [`add`](cli/writing-values.md#add) | Declares a secret and stores or generates its first value | Only for guided setup or hidden input |
| [`set`](cli/writing-values.md#set) | Stores a value you type or pipe in | No; `--missing` does |
| [`import`](cli/writing-values.md#import) | Brings a dotenv or JSON file's values into custody | Only to confirm deletion, which `--yes` answers; without either the source is kept |
| [`edit`](cli/writing-values.md#edit) | Opens your editor on a value | Only for the list offered when no name is given; the editor may need one |
| [`get`](cli/reading-values.md#get) | Decrypts one value to standard output | No |
| [`view`](cli/reading-values.md#view) | Shows one value, or offers a list to choose from | Only to offer the list |
| [`run`](cli/reading-values.md#run) | Starts a command with selected values in its environment | No |
| [`env`](cli/reading-values.md#env) | Prints selected values for another program to read | Refuses one on standard output unless `--allow-terminal` |
| [`credential`](cli/reading-values.md#credential) | Answers the credential helper protocol of AWS, Cargo or Terraform | Refuses one on standard output |
| [`list`](cli/reading-values.md#list) | Prints every name a person holds | No |
| [`log`](cli/reading-values.md#log) | Prints the access log | No |
| [`generate`](cli/generating-and-rotating.md#generate) | Mints values from declared generators | Only for prompts and the cascade confirmation |
| [`check`](cli/drift-and-convergence.md#check) | Reports drift and changes nothing | No |
| [`fix`](cli/drift-and-convergence.md#fix) | Updates recipients and policy, committing them in signed projects | For new grants in signed projects unless `--accept-recipients` approves them; `--yes` answers sops |
| [`merge`](cli/drift-and-convergence.md#merge) | Merges encrypted entries and stages the result, or installs the optional Git driver | For unanswered entries and for new SOPS recipients unless `--accept-recipients` approves them |
| [`prune`](cli/drift-and-convergence.md#prune) | Removes generated files no declaration names | Only for its one confirmation, which `--yes` answers |
| [`audit`](cli/password-managers.md#audit) | Compares declared password-manager and clan mappings | Where a store needs a password typed |
| [`sync`](cli/password-managers.md#sync) | Converges declared password-manager and clan mappings | Where a store needs a password typed |
| [`keygen`](cli/people-and-identities.md#keygen) | Mints a local identity | Only for the GnuPG profile's pinentry |
| [`migrate`](cli/migration-and-installation.md#migrate) | Executes or abandons a migration plan | No |
| [`identity`](cli/people-and-identities.md#identity) | Backs up or restores the local identity | Only where pinentry asks |
| [`adduser`](cli/people-and-identities.md#adduser) | Declares a person who holds nothing yet | No; it confirms on standard input unless `--yes` |
| [`removeuser`](cli/people-and-identities.md#removeuser) | Removes a person and records values to replace | Yes for affected files; signed changes require review |
| [`enroll`](cli/people-and-identities.md#enroll) | Takes a hardware key to a proven recovery identity | Yes |
| [`group`](cli/people-and-identities.md#group) | Edits one group's declared membership | No |
| [`rotate`](cli/generating-and-rotating.md#rotate) | Re-mints a value whose rotation deadline has passed | Only for the cascade confirmation, which `--yes` answers |
| [`rotation`](cli/generating-and-rotating.md#rotation) | Edits the rotation policy an entry names | No |
| [`sign`](../guides/signing.md) | Adopts signing, reviews a file or updates the roster | Asks for confirmation |
| [`trust`](../guides/signing.md) | Compares signers, shows the clone's trust or forgets it | Yes, except `--show` |
| [`upload`](cli/people-and-identities.md#upload) | Seeds a machine's own host identity | No |
| [`bundle`](cli/hosts.md#bundle) | Prepares a machine's encrypted files for offline delivery | No |
| [`deploy`](cli/hosts.md#deploy) | Installs bundles over SSH | Once for changed installation plans |
| [`host`](cli/hosts.md#host) | Manages boot and login installation | Setup and removal ask unless `--yes` |
| [`completions`](cli/tooling.md#completions) | Prints a shell's completion script | No |
| [`schema`](cli/tooling.md#schema) | Prints a published JSON Schema | No |
| [`provider`](cli/tooling.md#provider) | Serves secretspec's `safix://` provider, and registers it | Refuses one on standard input when bare |
| [`install`](cli/migration-and-installation.md#install) | Installs a manifest; what an activation runs | No |

## Global options

These are read before the subcommand.

```text
--entry <file>          evaluate <file> instead of the repository's flake
--nixpkgs <flake-ref>   resolve the generator sandbox's tools against this
                        flake reference instead of the declaring one
--profile <name>        read a declaration file's <name> profile rather than
                        its default one
--allow-older           accept older signed files for this command and name them
--accept-recipients     approve new access after reviewing the named recipients
-h, --help              print the help of safix, or of the subcommand after it
--version               print the version
```

`SAFIX_ENTRY`, `SAFIX_NIXPKGS` and `SAFIX_PROFILE` set the first three; a flag wins over its variable.

An `--entry` ending in `.toml` is a [declaration file](declaration-file.md), resolved by the resolver built into `safix` without nix.
Without `--entry`, a `safix.toml` at the repository root is one, unless its `[project] resolver` is `"nix"`.
`add`, `adduser`, `enroll`, `group` and `rotation` [choose the declaration to edit](declarations.md#flakesafixdeclarationfile) and commit a TOML edit with its policy; `upload` reads a machine from either form.
`generate` and `rotate` take tools for [sandboxed fragments](../guides/generators.md#the-sandbox) from `PATH` with the built-in resolver, even on a machine with Nix installed.
With `--profile`, `list` and `check` report that profile alone.

With a plain Nix file as `--entry`, `generate` and `rotate` need `--nixpkgs` or `SAFIX_NIXPKGS` to run a fragment.
Otherwise they refuse with `safix::generate_needs_nixpkgs` because `nix shell` needs a flake.

None of these options changes where a run stages or commits.
That is the repository git reports for the current directory, or the one `SAFIX_REPO_ROOT` names.

## The person a subcommand acts for

A `<user>` argument names a person the declarations declare.
Left out, it is `$USER` when the declarations name a person by that name, and otherwise the only declared person when there is exactly one; with neither, the run refuses with `safix::no_default_user`.

The file a value lives in, the key inside it and the recipients it is encrypted to all come from the declarations.
A name no declaration covers is refused with `safix::unknown_name` rather than given a destination.

## Where writes land with a vault declared

With `flake.safix.vault` declared, `SAFIX_VAULT_ROOT` names the vault's working tree, and every ciphertext write, public output and per-value record lands there instead of in the declaration root.
With the Rust resolver, `[vault].root` names a submodule or a plain clone below the declaration root.
Safix commits the vault first and records a submodule's new commit separately without taking other staged paths.
A plain clone has no such record.
See [The vault](../guides/vault.md).

## Exit status

A subcommand that finishes what it was asked exits 0.
A refusal exits 1, after writing the refusal to standard error: its code, its message and the way out, or one `safix: <message>` paragraph under `SAFIX_ERROR_FORMAT=plain`.
With `--json`, a refusal also prints a `refusal/1` document on standard output.

`SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` remove the run's staged plaintext and exit 130, 143, 129 and 131, the statuses a shell reports for a process ended by those signals.
`safix run` forwards them to its command instead; see [`run`](cli/reading-values.md#run).
A refusal that follows one of those signals, such as sops failing because the same Ctrl-C reached it, is not reported: the run exits with the signal's status instead.

## What is written for a terminal

What safix writes to standard error quotes names, descriptions and notes a repository declares.
Each control character in it other than a line feed or a tab, and each mark that reorders text, is written as `\u{…}`, so a declaration cannot move the cursor or rewrite a line; `list` shows a description the same way, on one line.

## What a run does to the terminal

`set`, `set --missing`, `generate`, `rotate`, `enroll`, and `sync` and `audit` over every target or over the keepassxc or bitwarden target, may ask for a value without echoing it.
Each of them turns the terminal's echo off as its first act when standard input is a terminal, and keeps it off until the run ends, so nothing typed while the run evaluates its declarations, decrypts or runs a generator is shown.
Line editing and the signal keys stay as they were, so Ctrl-C still interrupts.
`run --set-missing` and `run --ask-missing` do the same, and give the terminal back before the command starts.
A `run` that asks only because a declaration has it ask turns echo off once it has read the declarations, so a key typed before that is shown, and is discarded all the same.

A visible question gets the echo back for as long as it reads: a yes/no confirmation, a `line` prompt and a `multiline` prompt.
Every question and every first prompt of a value discards what was typed before it appeared, so a stray Enter, or a `y` typed ahead, answers nothing; only what is typed after the question is read.
The second entry of a value is typed after the first was seen, and is not discarded.
`adduser`, `init` and `import --delete` ask only yes/no questions: they leave echo alone, and discard what was typed before the question in the same way.

A child the run starts with the terminal as its standard input, which is the `enrollHook`, runs with echo as you had it, and the run turns it off again once the child exits.
`sops`, the age plugins it starts, a `pinentry`, and `ykman` or `age-plugin-yubikey` on the pseudo-terminal `enroll` gives them, each set the modes they need for their own reads and put back what they found, so they run under the held terminal.
They read what is pending when they ask: a key typed during the run, before one of them prompts, can reach that prompt, because the discard is safix's and they are not.

However a run ends, by finishing, by a refusal, by a panic, by Ctrl-C or `SIGTERM`, `SIGHUP` or `SIGQUIT`, or by its output closing, the terminal's attributes are put back as they were when it started.
A `SIGKILL` cannot be caught; `stty sane` restores a terminal one left without echo.
A key typed before the command started was echoed by the terminal under your shell, and nothing safix does can take that back.

## Refusals every subcommand can raise

| Code | When |
| --- | --- |
| `safix::usage` | The arguments match none of the subcommand's forms, or `--json` was given to a subcommand that defines no report |
| `safix::unknown_subcommand` | No subcommand has that name |
| `safix::unknown_option` | An option the subcommand does not take |
| `safix::option_needs_value` | An option that takes a value was the last argument |
| `safix::not_a_repository` | The subcommand needs a repository and there is none |
| `safix::nix_eval_failed`, `safix::nix_schema_mismatch` | The declarations could not be evaluated, or evaluated to a shape this version does not read |
| `safix::declaration_file_unparsable`, `safix::declaration_field_refused`, `safix::declaration_invalid`, `safix::declaration_name_collision`, `safix::declaration_not_at_root`, `safix::declaration_extends_unresolvable` | A declaration file breaks a rule; see [Declaration file](declaration-file.md) |
| `safix::unknown_profile` | `--profile` or `SAFIX_PROFILE` names an undeclared profile |
| `safix::unknown_user`, `safix::no_default_user`, `safix::unknown_name` | The person or the name cannot be resolved |
| `safix::vault_declared_without_root`, `safix::vault_root_without_declaration`, `safix::vault_not_a_repository`, `safix::vault_root_not_top_level` | The vault declaration and `SAFIX_VAULT_ROOT` disagree |
| `safix::vault_unfetched`, `safix::vault_record_failed` | A nested checkout is missing, or the declaration repository could not record its commit |
| `safix::file_unreadable`, `safix::file_unwritable`, `safix::document_operation` | A file or a cryptographic subprocess failed |
| `safix::sops_unavailable`, `safix::git_unavailable`, `safix::git_command_failed`, `safix::git_output_not_text` | A tool could not be run, or refused |

A subcommand that commits also refuses before it writes when the repository is mid-merge, rebase, cherry-pick or revert (`safix::mid_operation`), when a file it would commit has unmerged entries (`safix::conflict_entries`), and when such a file already has changes of yours a commit would sweep up (`safix::uncommitted_changes`).

## Verbs retired, reserved, or narrower here than in clan

`export` is retired permanently.
clan's own `vars export` writes every machine's vars, secret ones included, to plaintext on disk, and safix builds no such dump on either side of the boundary.
`sync clan` moves one declared mapping at a time, encrypted.
`env` prints a chosen selection for one program to read, and `run` hands one to a child process; neither writes a file that outlives the run.

`import` reads a dotenv or JSON source into memory and writes each key under the entry that delivers it, one commit per entry, never replacing a held value.
It is narrower than a bulk restore, and its inverse is `run` or `env`, not a file.

`upload` moves only a machine's own host identity, once, before that machine's first activation.
It is not clan's ongoing vars-delivery verb of the same name.
No subcommand delivers a value to a machine on an ongoing basis: activation does, through `install` reading the manifest safix's nix modules built, once the machine holds the identity `upload` seeded.
