---
title: "Commands: password managers and the clan bridge"
---

This page describes `audit` and `sync`, which compare and converge declared mappings between safix entries and another store: clan's vars, a KeePassXC database, a `pass` store, a Bitwarden vault or 1Password.
Each mapping is declared once, with its own direction or mode; see [Declaration options](../declarations.md#the-clan-bridge) and [Syncing password managers](../../guides/syncing-password-managers.md).
What every subcommand shares is in [Command reference](../cli.md).

## Targets and mapping names

Both subcommands take an optional target, `clan`, `keepassxc`, `pass`, `bitwarden` or `1password`, then optional mapping names.
With no target they act on every mapping of all five targets; naming a target narrows to its mappings, and naming mappings after it narrows to those.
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
On every store target that memory is one line, `safix-sync-v2 m=19456,t=2,p=1 <salt> <hash>`: an Argon2id hash of the agreed value under a salt of its own, kept in the store and never in the repository.
It is written only by a run that writes a side of the mapping, and a `safix-sync-v1 <sha256>` line from a release before 0.7.0 is read as it is until such a run replaces it.
A line that does not read is refused with `safix::sync_memory_unreadable` where the two sides differ.
The clan target keeps its own line in the companion entry, encrypted to the same audience as the entry it is about.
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
A two-way mapping remembers its last agreement in a companion item whose only attribute is `safix-sync-state`, valued the address; it holds a salted hash, never the value.
No field is carried and nothing is deleted.
The refusals are under [Secret Service](../refusals.md#secret-service); the guide is [Syncing with the desktop keyring](../../guides/secret-service.md).

## The lastpass target

```text
safix audit lastpass [<mapping>...] [--json]
safix sync lastpass [<mapping>...] [--json]
```

A mapping under `flake.safix.lastpass.mappings` names a site account by its full name, `<folder>/<name>`, and declares `safix-to-lastpass`, `lastpass-to-safix`, `two-way` or `backup`; all four are served.
Before any side is read, `lpass sync` must find the key without asking and `lpass ls --sync=now` must refresh the local copy; safix never runs `lpass login`.
Each written account is changed in the local copy with `edit --sync=no` and sent with `lpass sync`.
The value, the username, the url and the notes each cross on the standard input of their own `lpass edit --non-interactive` call with one trailing newline, which `lpass` drops; every call sets `LPASS_ASKPASS=false`.
A two-way mapping keeps its last agreement, the line described above, as the password of the account `<name>.safix-sync-state` beside the mapped account.
Lingering accounts are listed from the folders the declared addresses live in, and a companion whose mapping is gone is reported as safix's own record.
`SAFIX_LPASS` names the `lpass` to run.

Its refusals are `safix::manager_signed_out`, `safix::manager_refresh_failed`, `safix::manager_unavailable`, `safix::manager_item_ambiguous`, `safix::manager_item_absent`, `safix::manager_change_refused` for a value holding a NUL byte or a `url` without a scheme, and `safix::manager_command_failed`; see [Refusal codes](../refusals.md) and [Syncing with LastPass](../../guides/lastpass.md).

## The protonpass target

```text
safix audit protonpass [<mapping>...] [--json]
safix sync protonpass [<mapping>...] [--json]
```

A mapping under `flake.safix.protonpass.mappings` names a login item by `vault` and `title` and declares `safix-to-protonpass`, `protonpass-to-safix` or `backup`; `two-way` is refused at evaluation and, should it reach a run, with `safix::manager_mode_refused` before anything is read.
`pass-cli` changes an existing item only with `item update --field name=value`, an argument vector, so safix creates an absent item from a template on standard input (`item create login --from-template -`) and refuses to change one that exists with `safix::manager_change_refused`.
Before any side is read, `pass-cli info` must answer for a session; safix never runs `pass-cli login`.
`SAFIX_PROTON_PASS` names the `pass-cli` to run; see [Syncing with Proton Pass](../../guides/proton-pass.md).

## The dashlane target

```text
safix audit dashlane [<mapping>...] [--json]
safix sync dashlane [<mapping>...] [--json]
```

A mapping under `flake.safix.dashlane.mappings` names a credential by its exact `title` and declares `dashlane-to-safix`, the one mode: `dcli` has no command that creates or changes a credential, so `safix-to-dashlane`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before anything is read.
Before any side is read, `dcli status` must say `Logged in: Yes` and `Locked: No` and `dcli sync` must succeed; safix never logs in.
No lingering credentials are reported, since a credential is in no folder a mapping could name.
`SAFIX_DCLI` names the `dcli` to run; see [Syncing with Dashlane](../../guides/dashlane.md).

## The bws target

```text
safix audit bws [<mapping>...] [--json]
safix sync bws [<mapping>...] [--json]
```

A mapping under `flake.safix.bws.mappings` names a Bitwarden Secrets Manager secret by `project`, a UUID, and `key`, and declares `bws-to-safix`, the one mode: `bws` writes a secret only with its value in an argument vector, so `safix-to-bws`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before anything is read.
`BWS_ACCESS_TOKEN` must be set, and `bws` must accept it for the first mapped project, before any side is read.
Each project is listed once with `bws secret list <project> --output json`; a key two of its secrets share is refused with `safix::manager_item_ambiguous`, and a secret no mapping declares is reported.
`SAFIX_BWS` names the `bws` to run; see [Reading from Bitwarden Secrets Manager](../../guides/bitwarden-secrets-manager.md).

## The passbolt target

```text
safix audit passbolt [<mapping>...] [--json]
safix sync passbolt [<mapping>...] [--json]
```

A mapping under `flake.safix.passbolt.mappings` names a resource by its UUID, `id`, and declares `passbolt-to-safix`, the one mode: `go-passbolt-cli` writes a password only as `--password <value>`, so `safix-to-passbolt`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before anything is read.
Each resource is read with `passbolt get resource --id <id> --json`, standard input closed; the client logs in on every call from its own configuration, and the first call is the login check, before any side is read.
No lingering resources are reported.
`SAFIX_PASSBOLT` names the `passbolt` to run; see [Reading from Passbolt](../../guides/passbolt.md).

## The keeper target

```text
safix audit keeper [<mapping>...] [--json]
safix sync keeper [<mapping>...] [--json]
```

A mapping under `flake.safix.keeper.mappings` names a record by its `uid` and declares `keeper-to-safix`, the one mode: Keeper Commander has no private way to write a password, so `safix-to-keeper`, `two-way` and `backup` are refused at evaluation and, should one reach a run, with `safix::manager_mode_refused` before anything is read.
Each record is read with `keeper --skip-scan get --format json --legacy -- <uid>`, standard input closed and the working directory `/`; the first call is the login check, before any side is read.
An object that is not the record with that UID is refused with `safix::manager_item_ambiguous`, and a password Commander masks because the vault withholds it with `safix::manager_command_failed`.
No lingering records are reported.
`SAFIX_KEEPER` names the `keeper` to run; see [Reading from Keeper](../../guides/keeper.md).
