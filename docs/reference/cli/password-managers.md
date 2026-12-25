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

## Secret servers and cloud secret stores

```text
safix audit [openbao|hashicorp-vault|aws-secrets-manager|aws-parameter-store] [<mapping>...] [--json]
safix sync [openbao|hashicorp-vault|aws-secrets-manager|aws-parameter-store] [<mapping>...] [--json]
```

Both subcommands take these targets the way they take the password managers', with the modes `<target>-to-safix`, `safix-to-<target>`, `two-way` and `backup`; see [Syncing to secret servers and cloud secret stores](../../guides/secret-servers.md).
Before any mapping is read the client is checked to be authenticated (`bao token lookup`, `vault token lookup`, `aws sts get-caller-identity`), and a client that is not is refused with `safix::secret_store_signed_out`, a sealed server with `safix::secret_store_sealed`; safix runs neither a login nor an unseal.

A value reaches the client on standard input as `kv put` or `kv patch` with `<key>=-`, and every write carries `-cas` with the version this run read, so a secret another writer changed in between is refused with `safix::secret_store_moved` and kept.
A change patches the mapped key and keeps the secret's other keys.
No mode deletes, destroys or rolls back a version; the versions a write supersedes stay readable in the store.
On the two AWS targets a value reaches `aws` as `file:///dev/stdin`, a value holding a carriage return is refused with `safix::secret_store_value_altered` because the CLI's text-mode reader would turn it into a newline, a create fails where the name exists, and a change is preceded by a recheck of the version this run read, which narrows a race with another writer without closing it.
`audit` lists the secrets under the declared `prefix` that no mapping declares as lingering, and leaves out the companion secrets named `<path>.safix-sync-state`, where a two-way mapping keeps its last agreement.

The refusals are in [Refusal codes](../refusals.md#secret-servers-and-cloud-secret-stores).

## Doppler and Infisical

```text
safix audit [doppler|infisical] [<mapping>...] [--json]
safix sync [doppler|infisical] [<mapping>...] [--json]
```

Both subcommands take these targets with the modes `<target>-to-safix`, `safix-to-<target>`, `two-way` and `backup`; see [Syncing to Doppler and Infisical](../../guides/doppler-and-infisical.md).
Before any mapping is read, `doppler configs get` or `infisical secrets folders get` checks the client's token, and a run without one the service accepts is refused with `safix::secret_store_signed_out`.
On `infisical` the token comes from `INFISICAL_TOKEN` or `INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN` and never from the client's login session; without one the client is not started, because it would begin a login by itself.
The project and the config, or the instance, project, environment and folder, come from the declaration on every invocation.

A value reaches `doppler secrets set <NAME>` on standard input, and `infisical secrets set --file` through a link to `/dev/stdin`; neither argument vector carries it.
A value the client or the server would change is refused with `safix::secret_store_value_altered` before it is sent: on `doppler`, a carriage return at the end of a line or a line over 65535 bytes; on `infisical`, leading or trailing white space beyond one final newline.
References such as `${OTHER}` are read, compared and written as stored text.
Neither client offers a condition on a write, so the secret is read again just before it, and a change since the first read is refused with `safix::secret_store_moved`; that narrows a race with another writer without closing it.
A write is read back, and refused with `safix::secret_store_write_unverified` when the store holds something else.
No mode deletes a secret, and the values a write replaces stay in the service's version history.
`audit` lists the secrets under the declared `prefix` that no mapping declares as lingering, and leaves out the companions named `<NAME>_SAFIX_SYNC_STATE`; on `infisical` that listing makes the client fetch every value in the folder, of which safix reads only the names.

The refusals are in [Refusal codes](../refusals.md#secret-servers-and-cloud-secret-stores).
