---
title: "Commands: writing values"
---

This page describes `init`, `add`, `set`, `import` and `edit`, the subcommands that put values into custody.
What every subcommand shares, including the global options and the common refusals, is in [Command reference](../cli.md).

## init

```text
safix init [--from <dotenv>] [--user <name>] [--recipient <public-key>]
           [--project <name>] [--hybrid|--classic] [--yes]
```

Writes `safix.toml` and `.sops.yaml` at the repository root and commits them, for a project that declares nothing yet.
The file names the project, one person with their recipient, and, with `--from`, one declaration per key of that dotenv file, in source order, in the `default` profile.
Only names are written: the dotenv file's values are read only to find where each assignment ends, and they reach neither the file, the output nor a commit.

The recipient is `--recipient` when given; otherwise that of the age identity this machine already holds; otherwise a new identity is minted with `age-keygen` and appended to the identity file, which is never replaced or truncated.
Minting the default hybrid identity requires age 1.3.0 or later.
With an older age, pass `--classic` to mint a classic X25519 identity instead; otherwise safix refuses with `safix::keygen_kind_mismatch` before appending anything.
See [`keygen`](people-and-identities.md#keygen) for reader requirements.
The plan is printed and confirmed on standard input before anything is written.

`init` edits no nix file.
Beside a `flake.nix` it prints the line that points a flake-parts flake at the new file, `flake.safix.declarationFile = ./safix.toml;`, and the same declaration passed to `inputs.safix.lib.mkVault` for a plain flake; until one of them is added, the file is resolved without nix.
The path from a dotenv file to a running process is `safix init --from .env`, then `safix import .env --delete-source`, then `safix run --all -- <command>`.

### Options

```text
--from <dotenv>           declare one entry per key of this dotenv file
--user <name>             the person to declare; default the login name
--recipient <public-key>  their recipient; default this machine's identity
--project <name>          the project name; default the root directory's name
--hybrid                  mint a hybrid post-quantum identity if one is minted, the default
--classic                 mint a classic X25519 identity instead
--yes                     answer the confirmation in advance
```

### What it writes

`safix.toml` and `.sops.yaml`, in one commit.
Where an identity is minted, it is appended to `SAFIX_AGE_KEY_FILE`, or to `$XDG_CONFIG_HOME/sops/age/keys.txt`, outside the repository.

### Exit status

0 once the commit is made.

### Refusals

| Code | When |
| --- | --- |
| `safix::init_declarations_exist` | `safix.toml` or `.sops.yaml` exists at the root, or `--entry` names a nix file |
| `safix::bad_user_name` | `--user` or the login name is outside `[a-z0-9][a-z0-9_-]*` |
| `safix::bad_recipient`, `safix::hardware_recipient` | `--recipient` is not a well-formed recipient, or needs a card |
| `safix::import_source_unparsable`, `safix::import_source_not_regular`, `safix::import_key_unmappable` | The `--from` file cannot be read as dotenv, or a key maps to no entry name |
| `safix::scaffold_declined` | The confirmation was declined |
| `safix::key_management`, `safix::keygen_failed` | Minting the identity failed; nothing was appended |
| `safix::keygen_kind_mismatch` | `age-keygen` minted the other kind of identity than the one asked for; nothing was appended |

## add

```text
safix add [<user>] <name> [--description <text>] [--share-with <reader>]...
          [--machine <name>]... [--rotation <policy>] [--expires <date>] [--profile <name>]
          [--type <type> [--option <key>=<setting>]... [--public <name>]] [--no-value]
          [--allow-disk-staging]
```

Run `safix add` on a terminal to answer questions and review the declaration before confirming.
With a name, type the value twice without echo or pipe it in as for [`set`](#set).
Never pass the value in an argument: other processes and shell history can see it.
The description and generator settings are public, not places for secrets.

```sh
safix add alice API_TOKEN --share-with bob
safix add alice session_key --type hex --option bytes=32 --rotation quarterly
safix add alice deploy --type ssh_private_key --public deploy_pub
```

The holder, any other readers or machines, and the rotation policy must already be declared.
Use `--expires YYYY-MM-DD` for an issuer's deadline, with or without a rotation policy.
The value expires at the start of that day in UTC.
`check` reports a past date as expired, even after a value change, until you update the declaration.
`--profile` selects a declaration file profile, including one imported by a flake.
Native Nix entries have no profile table: their module selects the entries to include.
For standalone installations, see [packages for each generator](../../guides/generators.md#tools-for-safix-add).
For a [typed generator](../declarations.md#options-defaults-and-bounds), repeat `--option` for each setting and separate list items with commas.
`--public` names the unencrypted companion, such as the recipient of an age identity or the certificate of an X.509 identity.
`--no-value` commits only the declaration and policy; use `set` or `generate` later.
Generators that need temporary plaintext files require a memory-backed filesystem by default.
On macOS, [mount a private tmpfs](../../guides/macs-without-nix.md#install-for-one-account).
As with `generate`, `--allow-disk-staging` explicitly accepts disk-backed temporary files, whose bytes may remain after deletion.
It has no effect when the generator does not need files or you supply the value.

Commit tracked changes first.
The command checks the declaration before asking for a value.
It commits the declaration, policy, encrypted file and associated records together and prints the next command.
A separate vault has its own commit.
Use `set` or `rotate` instead for an existing name.
If the Nix module cannot be edited safely, add the lines the diagnostic gives you by hand.

If the command stops during publication, repeat it with the same arguments in the same checkout.
Safix uses Git and a local recovery record, without a signing key or password, to finish the commit or restore the previous files.
If it finishes the addition, it reports that the entry was already added and does not ask for the value again.
If it restores the old files, it starts the requested addition, so supply the value again.
Until recovery, `check` and `list` show the recovery command instead of reporting a partial state.
Readers such as `get` and `run` warn without changing the checkout and still work if the requested entry can be read and verified.

## set

```text
safix set [<user>] <name>
safix set --missing [<user>]
```

Prompts twice for a value without echoing it, writes it into the file the declarations place `<name>` in, and commits.
Echo is off from the moment the command starts, so a value typed while the declarations are evaluated is not shown; it is also not used, because what was typed before the first prompt appears is discarded, and only what you type after it is stored.
A key typed before the command started was echoed by the terminal under your shell, and nothing safix does can take that back.
[What a run does to the terminal](../cli.md#what-a-run-does-to-the-terminal) holds for every subcommand that asks.

A value is stored exactly as typed, on one line, with no trailing newline added.
When standard input is not a terminal, the value is read from it whole and stored exactly as sent: `printf '%s' "$TOKEN" | safix set alice grafana-token` stores no newline, and `echo` would store one.
The piped form has no confirmation, because the second prompt exists to catch a value mistyped without echo.
An empty pipe is refused as an empty prompt is.
A multi-line value is piped in, written with [`safix edit`](#edit), or minted by a generator.

`--missing` asks, in entry-name order, for every entry the person holds in the selected profile that is required, holds no value and has no generator.
It prints the file and key before each prompt and commits each value as the plain form does.
An empty first answer skips the entry, and the skipped entries are named at the end.
It needs a terminal; several values from a stream are `safix import -`.

The value passes through the terminal or the pipe it is read from, and through the memory of `safix` and the `sops` child that encrypts it.
It is written to no file in plaintext.

### Options

```text
--missing   ask for every required entry that holds no value and has no generator
```

### What it writes

The ciphertext file the entry is placed in, created through sops if it does not exist, and the entry's per-value record, `<user>/<name>.stamps` under the generator-records root (`state/safix/definitions` by default), which dates the write.
The two are committed together in one commit per value, with a message naming the entry and not the value.
A new value written into an existing SOPS file gives the file a new data key, so every value in it gets new ciphertext and the diff covers the whole file.
sops keeps a file's data key when it writes into it, and anyone the file named in an earlier commit can unwrap that key from there with their own identity; the new key keeps the value from someone taken out of the file's audience, including by an earlier version of `safix fix`.
Re-setting the value the file already holds writes nothing.
`import`, `edit` and `sync` write through the same path.

### Exit status

0 once every value asked for is committed; with `--missing`, also when entries were skipped.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_value_read`, `safix::no_confirmation_read` | Nothing was read at a prompt |
| `safix::entries_differ` | The two values typed differ; nothing was written |
| `safix::empty_value` | The value, typed or piped, is empty |
| `safix::public_not_editable` | The entry is a public output, which only its generator writes; it names the file and the `safix generate` that mints it again |
| `safix::missing_needs_terminal` | `--missing` ran with a standard input that is not a terminal |
| `safix::not_a_yaml_path` | The entry is placed outside the `.yaml` paths every creation rule covers |
| `safix::no_audience_for_file`, `safix::no_creation_rule` | The declarations or the committed `.sops.yaml` give the file no audience or no rule; run `safix fix` and commit it |
| `safix::recipient_drift`, `safix::candidate_recipients_unreadable` | The file, or the document prepared for it, is not encrypted to the declared audience |
| `safix::sops_create_failed` | sops could not create the file |

## import

```text
safix import [--only <key>]... [--format dotenv|json] [--declare]
             [--delete-source] [--yes] [<user>] <file>|-
```

Writes each key of a plaintext source under the entry whose delivery variable it is, so that `safix run` hands it back under the same name.
The source is a dotenv file, a JSON object of strings (a path ending in `.json`, or `--format json`), or `-` for a dotenv stream on standard input, and is at most 1 MiB.

No value is printed.
The plan lists each key with its line, its entry and one of `import`, `held (same)`, `held (different)` or `empty`.
An entry that already holds a value is never replaced; `safix set` replaces it.

The dotenv reader expands nothing and refuses what it would have to guess, naming the line: `$` and backticks outside single quotes, escapes other than `\"` and `\\` in double quotes, shell characters in an unquoted value, and a repeated key.
Single-quote such a value.

A key no entry delivers stops the run before anything is written.
`--only` narrows the run to the named keys, and `--declare` first adds the other keys to `safix.toml` in place.

`--delete-source` unlinks the file once every key in it is verified by decrypting its committed ciphertext and the file is unchanged since it was read.
It asks first on a terminal, and `--yes` answers; with neither, the source is kept.
It does not overwrite the file's blocks, so the plaintext can remain on the disk until they are reused.
A source that was committed to git stays in its history and in every clone; the run says so, and each such value is to be replaced at its issuer and set again.

The values are held in the memory of `safix` and of each `sops` child while they are written.

### Options

```text
--only <key>              import this key alone; repeat for more
--format dotenv|json      how to read the source; default from its name
--declare                 add the source's undeclared keys to safix.toml first
--delete-source           remove the file once every key is verified
--yes                     answer the deletion question in advance
```

### What it writes

With `--declare`, first `safix.toml` and the regenerated `.sops.yaml`, in one commit.
Then, for each key imported, the entry's ciphertext file and per-value record, in one commit per entry, as `set` writes them.
With `--delete-source`, it removes the source file.

### Exit status

0 once every key is imported or reported as held.

### Refusals

| Code | When |
| --- | --- |
| `safix::import_source_unparsable` | The source holds something the reader will not guess at |
| `safix::import_source_not_regular` | The source is a link, a directory, a device or larger than 1 MiB |
| `safix::public_not_editable` | A key is delivered by a public output, which only its generator writes |
| `safix::import_key_unmappable`, `safix::import_undeclared`, `safix::import_entry_derived` | A key maps to no entry name, is delivered by no entry, or names a derived entry |
| `safix::import_declare_needs_file` | `--declare` ran where the declarations are nix |
| `safix::import_delete_from_stream` | `--delete-source` was given with `-` |
| `safix::import_delete_unaccounted`, `safix::import_verification_failed`, `safix::import_source_changed`, `safix::import_delete_unconfirmed` | The source was kept: a key is not in custody with its bytes, a ciphertext does not decrypt to it, the file changed, or deletion was not confirmed |

The refusals of `set` apply to each write.

## edit

```text
safix edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] [<name>]
```

Opens `$VISUAL`, or `$EDITOR` when that is unset, on the value.
Neither set is a refusal naming both: the command opens no editor of its own choosing.
The command is split on whitespace and run directly rather than through a shell, so `EDITOR="code --wait"` works.
The staged file's path is an argument; the value is not.

An entry that holds no value yet opens on an empty buffer, so `edit` authors a value as well as amending one.
A public output is not editable: it is already plaintext in the repository, and its generator mints it.

The buffer is a file in a private staging directory of mode `0700` on a filesystem verified to be memory-backed, and the directory is removed however the run ends.
For `vim` and `nvim`, named bare or by a path whose last component is that name, three arguments are inserted after the operator's own arguments and before the staged path: `-n`, `--cmd`, and an autocommand.
For `nvim` the autocommand is `au BufRead * setlocal nobackup nomodeline noshelltemp noswapfile noundofile nowritebackup shadafile=NONE`.
For `vim` it is `au BufRead * setlocal nobackup nomodeline noshelltemp noswapfile noundofile nowritebackup viminfo=""`.
`-n` prevents the swap file nvim otherwise creates in its own state directory before the autocommand runs.
`vi` is not recognised, because on many hosts it is nvi or busybox vi, neither of which accepts `--cmd`.
Any other program, including `vi`, `view` and `gvim`, receives its own arguments and the path and nothing else, and there is no opt-out.

The value is in plaintext in the staged file for as long as the editor is open, readable by every process running as you, and in the editor's memory and on the terminal it draws on.
An editor that writes undo history, swap files or backups to a directory of its own, and vim or nvim configuration or plugins that write or send the buffer elsewhere, put plaintext where this command does not look.

An editor exiting non-zero, and a buffer left unchanged, each write nothing.
A buffer emptied is refused.
A buffer changed is written through the path `set` writes through, and committed.

With no `<name>`, every entry the person holds, less every public output, is offered in the list `safix view` draws, and choosing one proceeds as though it had been named.
The editor is settled before the list opens.
`--no-preview` hides the value pane.

### Options

```text
--allow-disk-staging  accept a disk-backed filesystem for the buffer
--no-preview          open the list with the value pane hidden
--reason <text>       why the value is revealed, for the access log
```

### What it writes

One access-log record for the value staged and one for each preview decryption, before each decryption.
A changed buffer is written and committed as `set` writes and commits a value.

### Exit status

0 when the value is committed, and when the buffer was left unchanged.

### Refusals

| Code | When |
| --- | --- |
| `safix::no_editor` | Neither `VISUAL` nor `EDITOR` is set |
| `safix::editor_failed` | The editor exited non-zero; nothing was written |
| `safix::empty_value` | The buffer was emptied |
| `safix::public_not_editable` | The entry is a public output |
| `safix::staging_not_memory_backed`, `safix::staging_unusable` | No memory-backed filesystem is available, or the staging path is unusable |
| `safix::picker_needs_terminal`, `safix::nothing_to_pick`, `safix::selection_cancelled` | The no-name form has no terminal, nothing to offer, or was left without a choice |
| `safix::reason_required`, `safix::reason_unusable`, `safix::access_log_unwritable`, `safix::user_config_unusable` | The [access log](../../concepts/access-log.md) refused before anything was decrypted |

The refusals of `set` apply to the write.
