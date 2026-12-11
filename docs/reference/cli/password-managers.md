---
title: "Commands: password managers and the clan bridge"
---

This page describes `audit` and `sync`, which compare and converge declared mappings between safix entries and another store: clan's vars, a KeePassXC database, a `pass` store, a Bitwarden vault or 1Password.
Each mapping is declared once, with its own direction or mode; see [Declaration options](../declarations.md#the-clan-bridge) and [Syncing password managers](../../guides/syncing-password-managers.md).
What every subcommand shares is in [Command reference](../cli.md).

## Targets and mapping names

Both subcommands take an optional target, `clan`, `keepassxc`, `pass`, `bitwarden` or `1password`, then optional mapping names.
With no target they act on every mapping of the `clan` and `keepassxc` targets; naming a target narrows to its mappings, and naming mappings after it narrows to those.
There is no `all` target.

A clan mapping declares a direction: `clan-to-safix`, `safix-to-clan` or `two-way`.
`--direction` narrows a clan run to the mappings declared with that value, without overriding any mapping's own direction, and is refused on the other targets.
A mapping on the other four targets declares a mode: `<target>-to-safix`, `safix-to-<target>`, `two-way` or `backup`.

Each value crosses to and from the other store on standard input and a pipe, never in an argument vector, with one exception: the Bitwarden client's session key travels in the environment of its child processes, because the client offers no other channel, and the same user can read that environment.
safix decrypts its own side in memory, and the other store's command holds the value while it runs.

## audit

```text
safix audit [clan|keepassxc|pass|bitwarden|1password] [<mapping>...] [--direction <value>] [--json]
```

Compares both sides of each selected mapping and writes nothing on either side.
Each mapping is reported as agreeing, diverged, diverged in named fields, or unjudgeable; on the clan target a disagreement is named by kind, as different values, a value on one side only, or a safix side that did not decrypt.
A diverged field is named and never printed.
A mapping this operator cannot decrypt, or that the store's command refused, is reported as unjudgeable rather than skipped.

Entries the other store holds where no mapping declares one are reported alongside as lingering, scoped to the selected mappings' machines, database group, store, folder or vault, and never move the exit status.
Nothing here removes one.

`audit` is separate from `check` because it needs what `check` refuses: a decryption of safix's side, and the other store's own credentials.

### Options

```text
--direction clan-to-safix|safix-to-clan|two-way
                     narrow the clan target to mappings declared with that direction
--json               print the report as one audit/1 document
```

Under `--json` each mapping carries its outcome word (`agreeing`, `diverged`, `fields_diverged`, `unjudgeable`; on the clan target `values`, `one_sided`, `safix_side_unreadable`, `unjudgeable`), whether it `fails`, and the names of diverged fields.

### What it writes

Nothing.
The KeePassXC target asks for the database password once on a terminal, and the Bitwarden target unlocks a locked client with one master-password prompt and locks it again afterwards.

### Exit status

1 when a mapping diverged or could not be judged; 0 otherwise.
Lingering entries do not change it.

### Refusals

`safix::unknown_mapping`, `safix::unknown_sync_mapping`, `safix::mapping_wrong_direction`, `safix::reserved_mapping_word`, `safix::mapping_name_needs_target` and `safix::direction_on_wrong_target` refuse the selection.
Each target's own refusals are in [Refusal codes](../refusals.md#the-clan-bridge), from the clan bridge to 1Password.

## sync

```text
safix sync [clan|keepassxc|pass|bitwarden|1password] [<mapping>...] [--direction <value>] [--json]
```

Converges each selected mapping in its own direction or mode.
Both sides are read and compared before either is written, so a run over mappings that agree writes nothing, and a second run straight after a first writes nothing.

| Mode | What converges |
| --- | --- |
| `safix-to-<target>`, `safix-to-clan` | The other store takes safix's value; an edit there to a mapped entry is overwritten, and reported |
| `<target>-to-safix`, `clan-to-safix` | safix takes the other store's value, through the path `safix set` writes through, and commits |
| `two-way` | Whichever side changed since the last agreement wins; both changed is a conflict, and nothing is written |
| `backup` | safix's value is written where the other store has none; a differing value there is reported and never overwritten |

No mode deletes an entry, an item, a field or a folder on either side.
A conflict is never resolved by a heuristic: the finding names the two one-way runs that each resolve it.

A two-way mapping remembers the last agreed state: in a companion safix entry named `<entry>-safix-bridge-sync-state` on the clan target, in a companion database entry named `<path>.safix-sync-state` on the KeePassXC and `pass` targets, and in a hidden or concealed custom field named `safix-sync-state` of the mapped item on the Bitwarden and 1Password targets.
On the KeePassXC target that memory is a digest of the agreed value, kept inside the encrypted database and never in the repository.
Deleting a companion is safe and returns the mapping to bootstrap: only an empty side is written until the two agree again.

The target-specific behaviour is summarised in `safix sync -h` and described in [Syncing password managers](../../guides/syncing-password-managers.md): on the clan target, clan's own command reads and writes each value, and a mapping whose clan generator clan considers outdated is refused; the KeePassXC target refuses a value carrying a newline, because `keepassxc-cli` reads a password as one line; the `pass` target writes the value then a field block of `login:`, `url:`, `notes:` and `tags:` lines; the Bitwarden target unlocks and never logs in, refreshes once before the first read, and addresses an item by folder and name; the 1Password target uses the operator's session and signs nothing in.

### Options

```text
--direction clan-to-safix|safix-to-clan|two-way
                     narrow the clan target to mappings declared with that direction
--json               print what each mapping did as one sync/1 document
```

### What it writes

On the other store, the values and fields of mappings that converge toward it.
In the repository, for each mapping that converges toward safix, the entry's ciphertext file and per-value record in a commit naming the mapping; for a clan two-way mapping, also its companion entry.
A refusal part way through reports the refusal alone, in both modes, and the writes and commits made before it stand.

### Exit status

1 when a mapping conflicted, was refused or could not be judged; 0 otherwise.
A refused mapping does not stop the others.

### Refusals

The refusals of `audit` apply, and `safix::source_has_no_value`, `safix::sync_source_empty` and `safix::generator_definition_drifted` refuse a mapping whose safix side holds no value or whose clan generator is outdated.
Each target's own refusals are in [Refusal codes](../refusals.md#the-clan-bridge).
