---
title: "Commands: reading and delivering values"
---

This page describes `get`, `view`, `run`, `env`, `list` and `log`.
The first four reveal values, and each of them appends a record to the [access log](../../concepts/access-log.md) before it decrypts anything; `list` and `log` decrypt nothing.
What every subcommand shares is in [Command reference](../cli.md).

## Revealing a value

`get`, `view`, `edit`, `run`, `env`, `identity backup` and the secretspec provider endpoint each take `--reason <text>`, or read `SAFIX_REASON` where the flag is absent, and record it beside the access.
A reason is one line of printable text of at most 512 bytes.
Where your config, the repository, or a detected coding-agent session requires a reason and none is given, the run refuses before decrypting; in a coding-agent session only the flag counts.
The record is written before the decryption, and where it cannot be written the run refuses unless your config sets `on_failure = "warn"`.

These refusals belong to every verb that reveals a value and are not repeated below: `safix::reason_required`, `safix::reason_unusable`, `safix::access_log_unwritable` and `safix::user_config_unusable`.

## get

```text
safix get [--reason <text>] [<user>] <name>
```

Decrypts one value to standard output.
The output is plaintext and is meant for a pipe; where standard output is a terminal, the value is on the screen and in its scrollback.
It needs an identity that opens the file: the owner's, or a recovery identity the owner's record names.

Under a `safix.toml`, `<name>` is the entry name (`DATABASE_URL` is `database_url`), read in the profile `--profile` selects.
`get` prints the value as stored: a declaration's `encoding`, `extract` and `as_path` take effect in `run` and `env`, not here.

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
| `safix::no_value_yet` | The file the name resolves to does not exist |
| `safix::document_operation` | sops could not decrypt the value, typically because no identity here opens the file |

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
  [--inherit-identity] [--allow-disk-staging] [--reason <text>]
```

Starts `<command>` with the selected entries in its environment and exits with its status.
Exactly one way of selecting is given: a scope the declaration file declares under `[scopes]`, entries by name with `--only` repeated, or `--all` for every entry the person holds under the profile.
Nothing is delivered by default.
Every word after `--` is the command's.

Each entry is delivered under its declared variable, or under its name in upper case with every other character written `_`.
An entry declared `as_path`, and an `age` or `binary` entry, is written to a file only its owner can read, in a staging root on a memory-backed filesystem that is removed when the command exits, and its variable holds the file's path.
What the command inherits and what it does not is in [Environment variables](../environment.md#what-safix-run-hands-its-command).

The selection is judged before anything is decrypted: a refused variable, two entries under one variable, a required entry holding no value and an unsatisfied presence group each stop the run before the command starts.

`SIGTERM` sent to safix is forwarded to the command, and an interrupt typed at the terminal reaches the command directly.

The values are in the command's environment for its lifetime, where any process of the same user can read them through `/proc/<pid>/environ`, and every process the command starts inherits them.
A file-delivered value is in plaintext in the staging root until the command exits.
safix writes no value to its own output.

### Options

```text
--scope <scope>       the entries a declared scope lists
--only <name>         this entry; repeat for more
--all                 every entry the person holds
--inherit-identity    leave the identity variables in the command's environment
--allow-disk-staging  stage file-delivered entries on a disk-backed root where no
                      memory-backed one exists
--reason <text>       why the values are revealed, for the access log
```

### What it writes

One access-log record naming every entry delivered, before anything is decrypted.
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
| `safix::composition_unresolved` | A `composed` reference names no deliverable entry or one holding no value, the references form a cycle, or the template does not parse |
| `safix::encoding_invalid`, `safix::extraction_failed` | After decryption, a value is not in its declared encoding or its `extract` pointer selects nothing |
| `safix::value_not_environment_safe` | A value holds a NUL byte; declare the entry `as_path` |
| `safix::staging_not_memory_backed`, `safix::staging_unusable` | A file-delivered entry has nowhere safe to be staged |
| `safix::command_unavailable` | The command was not found or could not be executed |

## env

```text
safix env --scope <scope> --format <format> [<user>]
safix env --only <name>... --format <format> [<user>]
safix env --all --format <format> [<user>]
  [--allow-terminal] [--reason <text>]
```

Prints the selected entries on standard output in one format, for another program to read.
Selection and variables are `run`'s.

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

## list

```text
safix list [--json] [<user>]
```

Prints every name the person holds, one row each, with nine columns: `NAME`, `ORIGIN` (where the entry came from), `SHARED` (whether one value serves every carrier), `GENERATOR`, `KEY` (the key it is read under), `CREATED`, `UPDATED`, `FILE` (the file serving it) and `ROTATES`.

`GENERATOR` shows a generator's own description where it has one, `yes` where it has a generator and no description, and `-` where the value can only be typed or transcribed.
`CREATED` and `UPDATED` come from the per-value record, in local time, and show `-` for a value written before that record existed.
`ROTATES` reads `12d 04:12:09` for a value with time left, days alone beyond a year, `due` past the deadline, and `-` for an entry naming no policy.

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
--verb <verb>   only records of this verb: get, view, edit, run, env, provider
                or identity-backup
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
