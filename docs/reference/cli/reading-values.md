---
title: "Commands: reading and delivering values"
---

This page describes `get`, `view`, `run`, `env`, `credential`, `list` and `log`.
The first five reveal values, and each of them appends a record to the [access log](../../concepts/access-log.md) before it decrypts anything; `list` and `log` decrypt nothing.
What every subcommand shares is in [Command reference](../cli.md).

## Revealing a value

`get`, `view`, `edit`, `run`, `env`, `credential`, `identity backup` and the secretspec provider endpoint each take `--reason <text>`, or read `SAFIX_REASON` where the flag is absent, and record it beside the access.
A reason is one line of printable text of at most 512 bytes.
Where your config, the repository, or a detected coding-agent session requires a reason and none is given, the run refuses before decrypting; in a coding-agent session only the flag counts.
The record is written before the decryption, and where it cannot be written the run refuses unless your config sets `on_failure = "warn"`.

These refusals belong to every verb that reveals a value and are not repeated below: `safix::reason_required`, `safix::reason_unusable`, `safix::access_log_unwritable` and `safix::user_config_unusable`.

## get

```text
safix get [--pending | --previous] [--no-fallback] [--reason <text>] [<user>] <name>
```

Decrypts one value to standard output.
A public output is printed from its plaintext file.
The output is plaintext and is meant for a pipe; where standard output is a terminal, the value is on the screen and in its scrollback.
It needs an identity that opens the file: the owner's, or a recovery identity the owner's record names.
During [service rotation](../../guides/rotating-secrets.md#recover-after-an-interruption), `--pending` reads the candidate and `--previous` reads the retained credential until retirement.
Neither option uses fallback stores or bypasses logging and reason requirements.

Under a `safix.toml`, `<name>` is the entry name (`DATABASE_URL` is `database_url`), read in the profile `--profile` selects.
`get` prints the value as stored: a declaration's `encoding`, `extract` and `as_path` take effect in `run` and `env`, not here.

An entry that declares [`fallback`](../declaration-file.md#fallback) and holds no value is read from the stores it names, as `run` reads it, and refused with `safix::value_missing` when none holds it; `--no-fallback` reads no store.

### Options

```text
--reason <text>   why the value is revealed, for the access log
```

### What it writes

One access-log record.

### Exit status

0 once the value is printed.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_value_yet` | The file the name resolves to does not exist, or for a public output holds nothing |
| `safix::document_operation` | sops or age could not decrypt the value; where no identity here opens the file, the message names where safix looked for one and what to set |

## view

```text
safix view [--no-preview] [--reason <text>] [<user>] [<name>]
```

Decrypts one value to the terminal.
With no terminal to write to, the value goes to standard output: what needs a terminal is offering a choice, not writing a value.

With no `<name>`, every entry the person holds is offered in a list.
A lone argument is a person when the declarations name one by that name, and an entry's name otherwise; an entry whose name is also a person's is reached by naming both.
Choosing an entry proceeds as though it had been named.

The list shows the first seven columns `safix list` prints, and Tab adds the last two, `FILE` and `ROTATES`.
It is drawn from the bottom of the terminal upwards: the rows, their column titles, a rule carrying the value pane's title, the pane, the query, and the key line:

```text
Enter choose · Esc/^C cancel · ↑↓ move · ←→/Home/End/Del edit · ^←→ scroll · Tab columns · ^P preview
```

The unmodified arrows, Home, End, Backspace and Delete move the caret in the query and edit it; Ctrl with an arrow scrolls the columns sideways, and neither direction leaves or wraps.
`^A` and `^E` also move to the two ends, because terminals disagree about how they spell Home and End.
Every other key is consumed and does nothing.
Each run of characters a query term matched is drawn bold and underlined.
A row past its rotation deadline is red, and its countdown ticks while the list is open.

What you type while the declarations are still being evaluated is not echoed, and reaches the list as typed once it opens: characters and Backspace edit the query, and Enter chooses.
`^C` in that time interrupts the run.
With a lone argument the keys are held the same way until the evaluation shows it named an entry, and are then left for your shell.
A key typed before the command started was echoed by the terminal under your shell, and nothing safix does can take that back.

The query syntax, the colours and the remembered state are printed by `safix view -h`.
The panes shown and the last choice are kept in `picker.json` under the [state directory](../environment.md#xdg_state_home).

The value under the cursor is decrypted into the pane once the cursor rests on it, and only one decrypted value is held at a time.
The pane is drawn in a region the terminal clears on exit, so no previewed value enters scrollback, and no previewed value is written to a file.
A chosen value is written to the terminal like `get`'s, and stays in scrollback.
`^P` and `--no-preview` hide the pane, and a hidden pane decrypts nothing until a choice is made.

### Options

```text
--no-preview      open the list with the value pane hidden
--reason <text>   why the value is revealed, for the access log
```

### What it writes

One access-log record for each preview decryption and one for the value shown; an entry the cursor passed over without resting has none.
`picker.json`, mode `0600`, on every toggle and every choice.

### Exit status

0 once the value is shown; 1 when the list is left without a choice.

### Refusals

| Code | When |
| --- | --- |
| `safix::picker_needs_terminal` | A choice is needed and there is no terminal; name the entry |
| `safix::nothing_to_pick` | The person holds nothing |
| `safix::selection_cancelled` | The list was left without a choice; the report is the code alone, and nothing decrypted is kept |
| `safix::no_value_yet`, `safix::document_operation` | As for `get` |

## run

```text
safix run --scope <scope> [<user>] -- <command> [<argument>...]
safix run --only <name>... [<user>] -- <command> [<argument>...]
safix run --all [<user>] -- <command> [<argument>...]
  [--redact | --no-redact] [--set-missing | --ask-missing] [--inherit-identity] [--allow-disk-staging]
  [--no-fallback] [--reason <text>]
```

Starts `<command>` with the selected entries in its environment and exits with its status.
Exactly one way of selecting is given: a scope the declaration file declares under `[scopes]`, entries by name with `--only` repeated, or `--all` for every entry the person holds under the profile.
Nothing is delivered by default.
Every word after `--` is the command's.

Each entry is delivered under its declared variable, or under its name in upper case with every other character written `_`.
An entry declared `as_path`, and an `age` or `binary` entry, is written to a file only its owner can read, in a staging root on a memory-backed filesystem that is removed when the command exits, and its variable holds the file's path.
What the command inherits and what it does not is in [Environment variables](../environment.md#what-safix-run-hands-its-command).

The selection is judged before anything is decrypted: a refused variable, two entries under one variable, a required entry holding no value and an unsatisfied presence group each stop the run before the command starts.
With `--set-missing`, a selected required entry that holds no value and has no generator is first asked for at the terminal, written and committed as [`set --missing`](writing-values.md#set) does, and the selection is judged again; an answer left empty leaves the entry missing, and a selection missing a generated entry is refused before anything is asked.
Without a terminal on standard input, `--set-missing` is refused with `safix::missing_needs_terminal`.
An entry declared `prompt` is asked for and stored this way without the flag.

With `--ask-missing`, the same entries are asked for and nothing is stored: each answer goes to the command and is forgotten when safix exits.
The two flags exclude each other, and `--ask-missing` applies to an entry declared `prompt` too.
An entry declared `stored = false` is asked for in this way whenever it is selected or an entry composed from it is, with either flag or none.
Entries are asked for in the order the scope lists them or `--only` names them, or by name under `--all`, those to be stored first, and each once.
An empty answer to one of these is refused with `safix::answer_empty` for a required entry and leaves out an optional one, and a member of an `exactly_one` group is asked for only while no other member is present.
These questions go to the controlling terminal and not to standard input; without a terminal the run is refused with `safix::prompt_needs_terminal` before anything is decrypted.
The reason is settled before any question, so a run refused for want of one has asked nothing and stored nothing.

An entry that declares [`fallback`](../declaration-file.md#fallback) and holds no value is read from the mapped stores it names, in order, once everything no store could supply has been found present and the reason has been settled.
The next store is asked only when one says the item does not exist; any other answer ends the run with that store's refusal, and the command is not started.
Standard error names the entry, each store asked and the address, and never the value.
Each store is opened once, and only when an entry reaches it.
Before the first is opened, every server the declarations name for the stores the selection may reach has to be one your environment names too, as [who is sent your session](../declaration-file.md#who-is-sent-your-session) says.
The value is delivered and not stored.
Presence groups are judged by what the stores answered, and the operator is asked, for an entry declared `prompt = true` and under `--set-missing` or `--ask-missing`, only for what none of them holds.
Where that question arises and there is no terminal, `safix::prompt_needs_terminal` comes after the stores have answered; where a question is certain, before any store is opened.

`SIGTERM` sent to safix is forwarded to the command, and an interrupt typed at the terminal reaches the command directly.

The values are in the command's environment for its lifetime, where any process of the same user can read them through `/proc/<pid>/environ`, and every process the command starts inherits them.
A file-delivered value is in plaintext in the staging root until the command exits.
safix writes no value to its own output.

Under masking, every value the run masks is replaced with `[REDACTED]` in the command's standard output and standard error, which safix then reads through pipes and copies to its own.
Masking applies with `--redact`, for a scope declared `redact = true`, and for an entry declared `redact = true`; it covers the delivered values, the values they are composed or extracted from, and each file-delivered value's contents, but no entry declared `redact = false`, and `--no-redact` turns it off.
Each value is matched as its bytes, without one trailing line break, in standard and URL-safe base64 with and without padding, percent-encoded with either case of hex, and JSON-escaped, wherever it falls across the command's writes; a spelling shorter than 6 bytes is not matched.
Output that may begin a value is held back at most 100 ms; then a run of four or more bytes that begins a value is copied as `[REDACTED]`, with the rest of that value masked as it arrives, and a shorter run is copied as it is, so up to three leading bytes of a value can appear where the command's write splits there and stalls. A run of four or more bytes that begins a value at the end of the output is masked, whether or not it was one.
The command sees pipes rather than a terminal on standard output and standard error, keeps its standard input, its process group and its signals, and its exit status is the run's.
Once it exits, what it has written is copied and the pipes are closed.
Masking is not containment: what the command writes anywhere else is not masked.

### Options

```text
--scope <scope>       the entries a declared scope lists
--only <name>         this entry; repeat for more
--all                 every entry the person holds
--inherit-identity    leave the identity variables in the command's environment
--allow-disk-staging  stage file-delivered entries on a disk-backed root where no
                      memory-backed one exists
--reason <text>       why the values are revealed, for the access log
--redact              mask every delivered value in the command's output
--no-redact           mask nothing, whatever the declarations say
--set-missing         ask for each selected required entry holding no value first,
                      and store what is typed
--ask-missing         ask for the same entries and store nothing
--no-fallback         read no mapped store for an entry safix holds no value for
```

### What it writes

One access-log record naming every entry delivered, before anything is decrypted; where a store answered, it names the store and is written once every store has answered and before anything is delivered.
A staging root for file-delivered entries, removed when the command exits.

### Exit status

The command's own status; `128 + n` for a command ended by signal `n`; 127 for a command that is not found and 126 for one that cannot be executed.

### Refusals

| Code | When |
| --- | --- |
| `safix::selection_required` | None of `--scope`, `--only` and `--all` was given |
| `safix::unknown_scope` | The scope is not declared |
| `safix::variable_refused` | An entry would be delivered under a variable the loader, a shell, a runtime or safix reads, such as `PATH`, `LD_PRELOAD` or `BASH_ENV` |
| `safix::variable_collision` | Two selected entries would be delivered under one variable |
| `safix::value_missing`, `safix::presence_violated` | A required entry holds no value, or a presence group is unsatisfied |
| `safix::fallback_server_unconfirmed`, `safix::fallback_config_in_repository` | A store an entry falls back on is at a server, or read with a client configuration, that only the repository chose; no store was contacted |
| `safix::fallback_empty` | A store an entry falls back on holds the item without a value |
| The refusals of a [store target](password-managers.md) | A store an entry falls back on is signed out, locked, unreachable, denies the read or finds several items |
| `safix::prompt_needs_terminal`, `safix::answer_empty` | There is an entry to ask for and no terminal, or a required one was answered with nothing |
| `safix::composition_unresolved` | A `composed` reference names no deliverable entry or one holding no value, the references form a cycle, or the template does not parse |
| `safix::encoding_invalid`, `safix::extraction_failed` | After decryption, a value is not in its declared encoding or its `extract` pointer selects nothing |
| `safix::key_unconvertible` | After decryption, a value does not hold the certificate or key its declaration converts it to |
| `safix::value_not_environment_safe` | A value holds a NUL byte; declare the entry `as_path` |
| `safix::staging_not_memory_backed`, `safix::staging_unusable` | A file-delivered entry has nowhere safe to be staged |
| `safix::command_unavailable` | The command was not found or could not be executed |
| `safix::redaction_too_large` | Under masking, the values' spellings hold more than 1 MiB together; nothing was started |

## env

```text
safix env --scope <scope> --format <format> [<user>]
safix env --only <name>... --format <format> [<user>]
safix env --all --format <format> [<user>]
  [--allow-terminal] [--no-fallback] [--reason <text>]
```

Prints the selected entries on standard output in one format, for another program to read.
Selection, variables and `--no-fallback` are `run`'s, and so is what an entry resting on a `fallback` is read from.

| Format | What is printed |
| --- | --- |
| `shell` | `export NAME='value'` lines, every byte but NUL spelled exactly, for `eval` |
| `dotenv` | `NAME='value'` lines; a value holding `'`, a line break or a byte that is not UTF-8 is refused |
| `json` | One object of variable to value; a value that is not UTF-8 is refused |
| `gha` | An `::add-mask::` line for every non-empty line of every value on standard output, then every variable appended to the file `GITHUB_ENV` names; a value that is not UTF-8 is refused |

The values are printed in plaintext, to whatever reads standard output; under `gha` they are also in the `GITHUB_ENV` file for the rest of the job.
A standard output that is a terminal is refused unless `--allow-terminal` is given.
An entry delivered as a file is refused, because nothing would remove the file.
A value a format cannot spell is refused before anything is printed.

### Options

```text
--scope <scope>                 the entries a declared scope lists
--only <name>                   this entry; repeat for more
--all                           every entry the person holds
--format shell|dotenv|json|gha  the format; required
--allow-terminal                print to a terminal
--reason <text>                 why the values are revealed, for the access log
```

### What it writes

One access-log record naming every entry printed.
Under `gha`, the variables appended to the `GITHUB_ENV` file.

### Exit status

0 once everything is printed.

### Refusals

| Code | When |
| --- | --- |
| `safix::env_to_terminal` | Standard output is a terminal and `--allow-terminal` was not given |
| `safix::path_not_deliverable` | A selected entry is delivered as a file |
| `safix::value_not_representable` | The format cannot spell a value |
| `safix::github_env_unset` | `--format gha` ran without `GITHUB_ENV` |
| `safix::variable_refused` | As for `run`; under `gha`, a variable beginning `GITHUB_` too |

The selection refusals of `run` apply.

## credential

```text
safix credential aws|cargo --scope <scope> | --only <name>... | --all [<user>]
safix credential terraform --scope <scope> | --only <name>... | --all get|store|forget <host>
  [--repository <dir>] [--reason <text>]
safix --cargo-plugin
terraform-credentials-safix <the words after "credential terraform">
```

Answers a tool's credential helper protocol on standard output, from the selected entries.
Each tool's credential is the entry delivered under the variable the tool itself reads, by `run`'s rule for variables, and only that entry is judged and decrypted, after the access is recorded with the verb `credential` and the protocol as its command.
Nothing is stored or removed.

| Protocol | What is answered |
| --- | --- |
| `aws` | AWS `credential_process` version 1 JSON from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with `SessionToken` when `AWS_SESSION_TOKEN` is delivered |
| `cargo` | Cargo's credential provider protocol v1 on standard input and output: a `get` answers `CARGO_REGISTRY_TOKEN` for crates.io and `CARGO_REGISTRIES_<NAME>_TOKEN` for the registry Cargo names `<name>`, with `cache` `session`, or `not-found`; `login`, `logout` and any other request are answered `operation-not-supported`; a refusal is answered as an `other` failure carrying its code |
| `terraform` | Terraform's credentials helper: `get <host>` answers `{"token":…}` from `TF_TOKEN_<host>`, with each `.` written `_` and each `-` written `__`, or `{}`; a host with a port or outside ASCII is answered `{}`; `store` reads its input through and refuses, and `forget` refuses |

`safix --cargo-plugin`, with no other argument, is how Cargo starts a provider; it serves `cargo` with the words of each request's `args`, which may begin with the global options.
Started through a link named `terraform-credentials-safix`, safix is `credential terraform` with the link's arguments.
These answers follow each tool's documented protocol and are tested by playing the tool's side; the tools themselves have not been run against them.

### Options

```text
--scope <scope>     the entries a declared scope lists
--only <name>       this entry; repeat for more
--all               every entry the person holds
--repository <dir>  find the repository from <dir> rather than the working directory
--reason <text>     why the value is revealed, for the access log
```

### What it writes

One access-log record naming the entries answered, when the selection holds one the tool asked for.

### Exit status

0 once the answer is printed, including `not-found` and `{}`.

### Refusals

| Code | When |
| --- | --- |
| `safix::credential_to_terminal` | Standard output is a terminal; nothing was decrypted |
| `safix::credential_variable_missing` | `aws` found neither, or only one, of `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` |
| `safix::credential_write_refused` | Terraform asked to `store` or `forget` a token |
| `safix::value_not_representable` | The credential is not UTF-8 |

The selection refusals of `run` apply.

## list

```text
safix list [--json] [<user>]
```

Prints every name the person holds, one row each, with nine columns: `NAME`, `ORIGIN` (where the entry came from), `SHARED` (whether one value serves every carrier), `GENERATOR`, `KEY` (the key it is read under), `CREATED`, `UPDATED`, `FILE` (the file serving it) and `ROTATES`.

`GENERATOR` shows a generator's own description where it has one, `yes` where it has a generator and no description, and `-` where the value can only be typed or transcribed.
`CREATED` and `UPDATED` come from the per-value record, in local time, and show `-` for a value written before that record existed.
`ROTATES` reads `12d 04:12:09` for a value with time left, days alone beyond a year, `due` past the deadline, and `-` for an entry naming no policy.
`list` names exposed entries below the table and marks them with `"exposed": true` in JSON, independently of the rotation deadline.

Entries declared `stored = false` are named under the table, since nobody holds them; under a flake, `list` names them with `--json` or a selected profile, because reading them otherwise costs an evaluation of its own, and `safix check` always does.
`--json` prints the same rows as one `list/1` document.
Its `created` and `updated` are whole seconds since the epoch, or `null` where the table shows `-`.
Its `rotation.state` is `none`, `remaining` or `due`, with `seconds` left where it is `remaining`.
A person who holds nothing lists as `"entries": []`.

`list` decrypts nothing and needs no identity.

### Options

```text
--json   print the rows as one list/1 document
```

### What it writes

Nothing.

### Exit status

0.

### Refusals

`safix::stamp_record_unparsable` when a per-value record is not the one line safix writes.

## log

```text
safix log [--name <name>] [--verb <verb>] [-n <count>] [--json]
```

Prints the access log: one line per value safix began to reveal, oldest first, with when, which verb, how it was reached (`named`, `preview` or `chosen`), whose entry, the outcome, the coding agent detected and the reason given.
A refused request is a line too.
No value, and no digest of one, is recorded.

The log is `$XDG_STATE_HOME/safix/access.jsonl`, or the path your [user config](../environment.md#user-config) names, mode `0600` in a `0700` directory.
At `max_size`, 1 MiB by default, it is renamed to `access.jsonl.1`, replacing an earlier one; `log` reads both, oldest first.
Entry names, holder names, repository paths and reasons are recorded, and can themselves be sensitive.

The log records the cooperative case and is not a control.
You own the file and can edit or delete it, and anything running as you can decrypt without safix and leave no record.

### Options

```text
--name <name>   only records naming this entry
--verb <verb>   only records of this verb: get, view, edit, run, env, provider,
                identity-backup or credential
-n <count>      only the newest <count> records
--json          the stored lines byte for byte, each one access-log-record/1
```

### What it writes

Nothing; reading the log reveals no value and is not recorded.

### Exit status

0, also when nothing has been recorded; 1 when a stored line is not a record this version reads, after printing the others.

### Refusals

| Code | When |
| --- | --- |
| `safix::not_a_count` | `-n` was given something other than a whole number |
| `safix::user_config_unusable` | The user config is unsafe or does not parse |
