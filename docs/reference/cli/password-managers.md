---
title: "Commands: password managers and the clan bridge"
---

This page describes `audit` and `sync`, which compare and converge declared mappings between safix entries and another store: clan's vars, a KeePassXC database, a `pass` store, a Bitwarden vault or 1Password.
Each mapping is declared once, with its own direction or mode; see [Declaration options](../declarations.md#the-clan-bridge) and [Syncing password managers](../../guides/syncing-password-managers.md).
What every subcommand shares is in [Command reference](../cli.md).

## Targets and mapping names

Both subcommands take an optional target, then optional mapping names; the targets are `clan`, `keepassxc`, `pass`, `bitwarden`, `1password` and each one with a section below.
With no target they act on every mapping of every target; naming a target narrows to its mappings, and naming mappings after it narrows to those.
There is no `all` target.

A clan mapping declares a direction: `clan-to-safix`, `safix-to-clan` or `two-way`.
`--direction` narrows a clan run to the mappings declared with that value, without overriding any mapping's own direction, and is refused on the other targets.
A mapping on any other target declares a mode: `<target>-to-safix`, `safix-to-<target>`, `two-way` or `backup`.

Each value crosses to and from the other store on standard input and a pipe, never in an argument vector, with one exception: the Bitwarden client's session key travels in the environment of its child processes, because the client offers no other channel, and the same user can read that environment.
safix decrypts its own side in memory, and the other store's command holds the value while it runs.

## audit

```text
safix audit [<target>] [<mapping>...] [--direction <value>] [--json]
```

Compares both sides of each selected mapping and writes nothing on either side.
Each mapping is reported as agreeing, diverged, diverged in named fields, or unjudgeable; on the clan target a disagreement is named by kind, as different values, a value on one side only, or a safix side that did not decrypt.
A diverged field is named and never printed.
A mapping this operator cannot decrypt, or that the store's command refused, is reported as unjudgeable rather than skipped.

Entries the other store holds where no mapping declares one are reported alongside as lingering, scoped to the selected mappings' machines, database group, store, folder or vault, and never move the exit status.
Nothing here removes one.

When the selected mappings name one safix entry in more than one of KeePassXC, `pass`, Bitwarden and 1Password, an `across stores:` table follows every target's section: one block per entry, one line per mapping, saying whether that store `agrees` with safix, `differs`, `holds nothing`, has `fields differ`, or is `unreadable`.
It never changes the exit status.

`audit` is separate from `check` because it needs what `check` refuses: a decryption of safix's side, and the other store's own credentials.

### Options

```text
--direction clan-to-safix|safix-to-clan|two-way
                     narrow the clan target to mappings declared with that direction
--json               print the report as one audit/1 document
```

Under `--json` each mapping carries its outcome word (`agreeing`, `diverged`, `fields_diverged`, `unjudgeable`; on the clan target `values`, `one_sided`, `safix_side_unreadable`, `unjudgeable`), whether it `fails`, and the names of diverged fields; the cross-store table is a top-level `linked` array, absent when no entry is mapped to more than one store.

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
safix sync [<target>] [<mapping>...] [--direction <value>] [--json]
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

The KeePassXC, `pass`, Bitwarden and 1Password targets converge in one engine, and a run judges every selected mapping of one safix entry together, whichever of those targets it is declared on.
A store moved when it changed since its last agreement on a two-way mapping, or when a `<target>-to-safix` mapping names it and it differs from safix.
With one mover, or several holding the same value, safix takes that value once and every other mapping of the entry converges to it in the same run.
With movers holding different values, nothing is written for the entry and every mapping of it reports `conflict`, naming the mappings that moved; a `<target>-to-safix` mapping whose store would be left behind by the mover is reported the same way.
A mapping of the entry that could not be read withholds the entry's pull and pushes with `safix::sync_group_incomplete`, and a pull safix's write path refused withholds the pushes it would have fed with `safix::sync_group_pull_refused`.
A run narrowed to a target or to mappings judges only what it selected.
Every pull into safix is written before any push, and the pushes to one store are issued together.

The target-specific behaviour is summarised in `safix sync -h` and described in [Syncing password managers](../../guides/syncing-password-managers.md): on the clan target, clan's own command reads and writes each value, and a mapping whose clan generator clan considers outdated is refused; the KeePassXC target refuses a value carrying a newline, because `keepassxc-cli` reads a password as one line; the `pass` target writes the value then a field block of `login:`, `url:`, `notes:` and `tags:` lines; the Bitwarden target unlocks and never logs in, refreshes once before the first read, and addresses an item by folder and name; the 1Password target uses the operator's session and signs nothing in.

### Options

```text
--direction clan-to-safix|safix-to-clan|two-way
                     narrow the clan target to mappings declared with that direction
--json               print what each mapping did as one sync/1 document
```

Under `--json` a `conflict` raised across stores carries `contested_with`, the mappings of the entry that moved.

### What it writes

On the other store, the values and fields of mappings that converge toward it.
In the repository, for each mapping that converges toward safix, the entry's ciphertext file and per-value record in a commit naming the mapping; for a clan two-way mapping, also its companion entry.
A refusal part way through reports the refusal alone, in both modes, and the writes and commits made before it stand.

### Exit status

1 when a mapping conflicted, was refused or could not be judged; 0 otherwise.
A refused mapping does not stop the others.

### Refusals

The refusals of `audit` apply, and `safix::source_has_no_value`, `safix::sync_source_empty` and `safix::generator_definition_drifted` refuse a mapping whose safix side holds no value or whose clan generator is outdated; `safix::sync_group_incomplete` and `safix::sync_group_pull_refused` are reported for a mapping another mapping of its entry withheld.
Each target's own refusals are in [Refusal codes](../refusals.md#the-clan-bridge).

## The secret-service target

```text
safix audit secret-service [<mapping>...] [--json]
safix sync secret-service [<mapping>...] [--json]
```

Compares or converges `flake.safix.secretService.mappings` with items in the Secret Service on the session bus, through libsecret's `secret-tool`.
An address is the mapping's attributes, written `name=value`, sorted and space-separated, such as `account=alice service=grafana`.

The run opens with one `secret-tool search` naming no item and refuses with `safix::secret_service_unreachable` if no Secret Service answers within 10 seconds.
Each mapping is then read with `secret-tool search --all` and `secret-tool lookup`, and written with `secret-tool store`, the value on standard input.
Every item written is read back.
A two-way mapping remembers its last agreement in a companion item whose only attribute is `safix-sync-state`, valued the address; it holds a digest, never the value.
No field is carried and nothing is deleted.
The refusals are under [Secret Service](../refusals.md#secret-service); the guide is [Syncing with the desktop keyring](../../guides/secret-service.md).

## The sops-file target

```text
safix audit sops-file [<mapping>...] [--json]
safix sync sops-file [<mapping>...] [--json]
```

Compares or converges `flake.safix.sopsFile.mappings` with single values in SOPS files safix does not govern, through `sops`.
An address is `<file>#<key>`, with the key path's parts separated by `/`.

Each file is decrypted once per run, in memory.
A write runs `sops set --value-stdin` on a copy beside the file, the value on standard input, checks that the value is encrypted, that nothing else changed and that it decrypts to what was written, and then replaces the file.
The file's recipients and data key are never changed, no key is removed, and nothing is committed.
A two-way mapping remembers its last agreement encrypted in the same file, under `safix-sync-state`.
No field is carried.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with a SOPS file safix does not govern](../../guides/sops-files.md).

## The age-dotenv target

```text
safix audit age-dotenv [<mapping>...] [--json]
safix sync age-dotenv [<mapping>...] [--json]
```

Compares or converges `flake.safix.ageDotenv.mappings` with single keys of dotenv files encrypted whole with age, through `age`.
An address is `<file>#<KEY>`, with the file by its declared name.

A write encrypts the whole file again to exactly the recipients `flake.safix.ageDotenv.files.<name>.allRecipientsAfterWrite` lists; anyone not listed loses access, and safix cannot tell who that is.
Every mode but `age-dotenv-to-safix` is refused where the list is empty.
The new file is decrypted with your own identity and compared before it replaces the old one, so a list you are not on is refused with the file as it was.
Every other line keeps its bytes, no line is removed, and nothing is committed.
A two-way mapping remembers its last agreement in a comment line inside the file.
No field is carried.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with an age-encrypted dotenv file](../../guides/age-dotenv.md).

## The gopass and passage targets

```text
safix audit gopass|passage [<mapping>...] [--json]
safix sync gopass|passage [<mapping>...] [--json]
```

Compares or converges `flake.safix.gopass.mappings` with entries of the stores gopass mounts, or `flake.safix.passage.mappings` with entries of the store `flake.safix.passage.store` names, through each tool's own command.
An address is the entry's path.

A run asks for the list of entries first and refuses where there is no store.
A value and its fields cross to `insert` on standard input and back from `show` on standard output, and every write is read back.
All four fields are carried, in the layout [the pass target](#the-pass-target) writes.
A two-way mapping remembers its last agreement in the entry `<path>.safix-sync-state`.
No entry is removed, and no recipient of a store is changed.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with gopass and passage](../../guides/gopass-and-passage.md).

## The ejson target

```text
safix audit ejson [<mapping>...] [--json]
safix sync ejson [<mapping>...] [--json]
```

Compares safix's entries with, or pulls them from, single values in EJSON files, as `flake.safix.ejson.mappings` declares them, through `ejson decrypt`.
An address is `<file>#<key>`, with the key path's parts separated by `/`.

`ejson-to-safix` is the only mode: every mode that writes is refused at evaluation, and again before `ejson` runs.
`ejson` decrypts every value of a file to reach one; safix reads the output in memory once per run, keeps the values mappings name and wipes the rest.
No field is carried.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Reading an EJSON file](../../guides/ejson.md).

## The kubernetes target

```text
safix audit kubernetes [<mapping>...] [--json]
safix sync kubernetes [<mapping>...] [--json]
```

Compares or converges `flake.safix.kubernetes.mappings` with single keys of Kubernetes Secrets, through `kubectl`.
An address is `<namespace>/<secret>#<key>`.

Every invocation names the declared context; the current context is never used.
A run asks the server for its version first and refuses where it does not answer.
A Secret that is not there is created from a manifest on standard input; one that is there receives a merge patch on standard input naming the one key, so its other keys, labels and type stay.
Every write is read back, and nothing is deleted.
A two-way mapping remembers its last agreement in the Secret `<secret>.safix-sync-state`, under the same key.
No field is carried.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with a Kubernetes Secret](../../guides/kubernetes.md).

## The macos-keychain target

```text
safix audit macos-keychain [<mapping>...] [--json]
safix sync macos-keychain [<mapping>...] [--json]
```

Compares or converges `flake.safix.macosKeychain.mappings` with generic password items of one macOS keychain, through `/usr/bin/security`.
An address is `service=<service> account=<account>`.

A read is `find-generic-password -g`.
A write is one command on the standard input of `security -i`, the value in hexadecimal, and is read back; the command's argument vector is `-i`.
A value longer than about 1900 bytes is refused, because `security` reads a command of at most 4094 bytes there.
Nothing is unlocked and nothing is deleted.
A two-way mapping remembers its last agreement in an item whose service is `<service>.safix-sync-state`.
No field is carried.
This target was written from Apple's manual and source and has not been run against a real keychain.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with the macOS keychain](../../guides/macos-keychain.md).

## The setec target

```text
safix audit setec [<mapping>...] [--json]
safix sync setec [<mapping>...] [--json]
```

Compares or converges `flake.safix.setec.mappings` with the active versions of secrets on one setec server, through the `setec` command.
An address is the secret's name.

A write is `setec put --verbatim` with the value on standard input, then `setec activate` for the version it saved, then a read back.
No version is ever deleted, so the value before a write can still be activated.
A two-way mapping remembers its last agreement in the secret `<name>.safix-sync-state`.
No field is carried.
This target was written from the command's source and has not been run against a real server.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with setec](../../guides/setec.md).
