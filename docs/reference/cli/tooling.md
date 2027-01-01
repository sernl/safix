---
title: "Commands: completions, schemas and the secretspec provider"
---

This page describes `completions`, `schema` and `provider`.
What every subcommand shares is in [Command reference](../cli.md).

## completions

```text
safix completions bash|zsh|fish|nushell
safix completions --candidates -- <word>...
```

Prints one shell's completion script, to load once or to install where the shell looks for completions:

```text
bash      source <(safix completions bash)
zsh       safix completions zsh > "${fpath[1]}/_safix"
fish      safix completions fish > ~/.config/fish/completions/safix.fish
nushell   safix completions nushell | save -f ($nu.user-autoload-dirs | first | path join safix.nu)
```

A package built with nix installs all four.

Each script asks `safix completions --candidates` for every candidate.
That form takes the words of the line up to the cursor and prints what the last one may be, one per line, as `value` or `value<TAB>description`; a line `:files` asks the shell to add its own file completion.
Subcommands, flags, flag values and targets come from the grammar the command parses with.
Person, entry, mapping, machine, group and policy names come from the declarations, read as the subcommand would read them, so a Tab evaluates only what Enter on the same line would.

Names a flake evaluation produced are cached under `$XDG_CACHE_HOME/safix/completion`, or `~/.cache/safix/completion`, in a directory of mode `0700` and files of mode `0600`, until a tracked file of the repository changes; names read through `--entry` are also dropped after ten minutes.
A cache another user owns or could write is ignored, and one inside the repository or the vault is never written.
`SAFIX_COMPLETION_CACHE=off` evaluates on every Tab instead.

Ctrl-C during a Tab that is waiting on an evaluation ends the evaluation and gives the line back in bash, zsh and fish.
nushell reads the keyboard itself while a completer runs, so there Ctrl-C reaches no process: nushell 0.116.1 held the line until the evaluation ended.
The nushell script therefore sets `SAFIX_COMPLETION_DEADLINE`, ten seconds unless you set it, after which the evaluation is killed and the Tab offers no names; raise it for a flake whose evaluation takes longer, or let one Tab in another shell fill the cache.

Completion offers names, never values.
A name is offered only when it matches `[A-Za-z0-9_][A-Za-z0-9_.@+-]*`, so nothing offered can read as shell syntax or as an option.

### Options

```text
--candidates   print the candidates for the words after --
```

### What it writes

The script on standard output; with `--candidates`, the candidates and the cache.

### Exit status

0; `--candidates` always exits 0 and prints nothing on standard error, so a broken declaration completes nothing.

### Refusals

`safix::usage` for a shell it has no script for.

## schema

```text
safix schema [<name>]
```

With no name, lists the name of every published schema, one per line: `access-log-record`, `audit`, `check`, `declaration-file`, `deploy`, `list`, `migrate-receipt`, `migration-plan`, `refusal`, `rotate-due` and `sync`.
With a name, prints that schema byte for byte as it is committed under `schema/`.
It reads nothing outside the binary, so it needs no repository, no nix and no identity.
See [JSON output](../json-output.md).

### Options

None.

### What it writes

Nothing.

### Exit status

0.

### Refusals

`safix::unknown_schema` for a name it does not publish.

## provider

```text
safix provider
safix provider register
safix provider allow|revoke <directory>
```

Bare, this is the endpoint secretspec starts for a manifest naming `safix://` or `safix://<holder>`.
It speaks version 1 of secretspec's provider protocol on standard input and output, serves reads of the holder's entries in the repository holding the manifest, and refuses every write.
A person does not type it, and with a terminal on standard input or standard output it refuses.
Each value it serves crosses the pipe to secretspec in plaintext, and from there is wherever secretspec puts it.

The endpoint serves only repositories whose root is on your provider-roots list, `$XDG_CONFIG_HOME/safix/provider-roots` or `~/.config/safix/provider-roots`, which is refused unless it is a regular file you own that nobody else can write.
Every value served is recorded in your access log with the reason secretspec passes.
A public output is served from its plaintext file.
The methods it answers are described in `schema/secretspec-provider.openrpc.json`.

`register` writes the claim through which secretspec finds the endpoint, `safix.secretspec.json` in your secretspec `providers.d` directory, naming this executable and the variables the endpoint reads; an identical claim is left as it is.
`allow` adds a repository root to the provider-roots list and `revoke` removes one.
See [Using safix from secretspec](../../guides/secretspec.md) and [Provider roots](../environment.md#provider-roots).

### Options

None.

### What it writes

The endpoint writes one access-log record per value served.
`register` writes the claim; `allow` and `revoke` rewrite the provider-roots list.
None of them commits.

### Exit status

The endpoint exits 0 when secretspec closes its input; `register`, `allow` and `revoke` exit 0 once written.

### Refusals

| Code | When |
| --- | --- |
| `safix::provider_on_terminal` | The bare endpoint was started with a terminal on standard input or standard output |
| `safix::provider_root_not_allowed`, `safix::provider_roots_unsafe` | The repository is not on the list, or the list is unsafe |
| `safix::provider_claim_conflict` | A different claim already exists at the claim's path |

A refusal while serving a request is answered on the wire as its kind and its stable `safix::` code, never its message, because the message names entries, people and paths; the endpoint writes nothing to standard error.
The access-log refusals of the revealing verbs apply to each read; see [Revealing a value](reading-values.md#revealing-a-value).
