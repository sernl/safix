---
title: "Commands: password managers and the clan bridge"
---

This page describes `audit` and `sync`, which compare and converge declared mappings between safix entries and another store: clan's vars, a password manager, a file or store other tools keep, a cluster, or a secret server or cloud secret store.
[The targets at a glance](#the-targets-at-a-glance) lists every one.
Each mapping is declared once, with its own direction or mode; see [Declaration options](../declarations.md#naming-a-mapping) and [Syncing password managers](../../guides/syncing-password-managers.md).
What every subcommand shares is in [Command reference](../cli.md).

## Targets and mapping names

Both subcommands take an optional target, then optional mapping names; the targets are the first column of [the table below](#the-targets-at-a-glance).
With no target they act on every mapping of every target; naming a target narrows to its mappings, and naming mappings after it narrows to those.
There is no `all` target.

A clan mapping declares a direction: `clan-to-safix`, `safix-to-clan` or `two-way`.
`--direction` narrows a clan run to the mappings declared with that value, without overriding any mapping's own direction, and is refused on the other targets.
A mapping on any other target declares a mode: `<target>-to-safix`, `safix-to-<target>`, `two-way` or `backup`.

Each value crosses to and from the other store on standard input and a pipe, never in an argument vector, with one exception: the Bitwarden client's session key travels in the environment of its child processes, because the client offers no other channel, and the same user can read that environment.
safix decrypts its own side in memory, and the other store's command holds the value while it runs.

## The targets at a glance

"All four" modes are `safix-to-<target>`, `<target>-to-safix`, `two-way` and `backup`.
The version is the one the target was written against or is checked with; another may behave differently.
The memory column says where a two-way mapping keeps [the record of its last agreement](#sync).

The label links to the guide for each target.
**Real store** means safix ran against the local tool or server itself.
**Experimental: real client** means the client ran against an imitation or an alternative server, not the named service.
**Experimental: imitation** means the current target tests imitate the client or API.
The last column distinguishes automated checks from manual observations and earlier tests.

Experimental targets may change in a minor release.
Please report problems without including tokens, keys or secret values.

| Target | Test coverage and guide | Tool and version | Modes | How a value travels | Two-way memory | What was observed |
| --- | --- | --- | --- | --- | --- | --- |
| `clan` | [Experimental: imitation](../../guides/syncing-password-managers.md) | `clan`; no version recorded | `clan-to-safix`, `safix-to-clan`, `two-way` | Standard input of `clan vars set`, standard output of `clan vars get` | The safix entry `<entry>-safix-bridge-sync-state` | Current tests imitate `clan`; the real check was removed in 0.3.0 |
| `keepassxc` | [Real store](../../guides/syncing-password-managers.md) | `keepassxc-cli` 2.7.12, checked with 2.8.0 | All four | One line on standard input; declared fields in the argument vector, as literals only | The entry `<path>.safix-sync-state` | Real tool (`safix-store-cli`) |
| `pass` | [Real store](../../guides/syncing-password-managers.md) | `pass` 1.7.4 | All four | The whole entry on standard input | The entry `<path>.safix-sync-state` | Real tool (`safix-pass-cli`) |
| `bitwarden` | [Experimental: real client](../../guides/syncing-password-managers.md) | `bw` 2026.8.0, checked with 2026.10.1 | All four | The item as base64 JSON on standard input; the session key in the client's environment | A hidden custom field of the item, `safix-sync-state` | Real client against a Vaultwarden 1.37.4 server in a virtual machine (`safix-bitwarden-vaultwarden`); Bitwarden's service was not |
| `1password` | [Experimental: imitation](../../guides/syncing-password-managers.md) | `op`, from its published reference; no version recorded | All four; with a Connect server, `1password-to-safix` | The item as JSON on standard input | A concealed field of the item, `safix-sync-state` | Stand-in |
| `secret-service` | [Real store](../../guides/secret-service.md) | `secret-tool` 0.21.7 | All four | Standard input of `secret-tool store` | An item whose one attribute is `safix-sync-state`, valued the address | Linux: GNOME Keyring 50.0 and KeePassXC 2.8.0 (`safix-secret-service-cli`) |
| `lastpass` | [Experimental: real client](../../guides/lastpass.md) | `lpass` 1.6.2 | All four | Standard input of one `lpass edit` per field | The account `<name>.safix-sync-state` | Real client built with the mock server of its own test suite (`safix-lastpass-mock`) |
| `protonpass` | [Experimental: imitation](../../guides/proton-pass.md) | `pass-cli` 2.5.1, with the reference for 2.8.2 | `safix-to-protonpass`, `protonpass-to-safix`, `backup`; never changes an existing item | A template on the standard input of `item create login` | None | Stand-in; the real client's help and signed-out answers were read by hand |
| `dashlane` | [Experimental: imitation](../../guides/dashlane.md) | `dcli` 6.2652.0 | `dashlane-to-safix` | Standard output of `dcli password` | None | Stand-in |
| `bws` | [Experimental: real client](../../guides/bitwarden-secrets-manager.md) | `bws` 2.1.0 | `bws-to-safix` | Standard output of `bws secret list` | None | Stand-in; the real client was run once by hand against a local server |
| `passbolt` | [Experimental: real client](../../guides/passbolt.md) | `passbolt` (`go-passbolt-cli`) 0.5.2 | `passbolt-to-safix` | Standard output of `passbolt get resource` | None | Real client, double: the test answers as the server (`safix-passbolt-client`) |
| `keeper` | [Experimental: imitation](../../guides/keeper.md) | Keeper Commander 18.2.1 | `keeper-to-safix` | Standard output of `keeper get` | None | Stand-in; the real command's signed-out answer and its JSON over records put in its cache were seen once by hand |
| `sops-file` | [Real store](../../guides/sops-files.md) | `sops` 3.13.3 | All four | Standard input of `sops set --value-stdin` | In the same file, encrypted, under `safix-sync-state` or a key beside the mapped one | Real tool, with age recipients (`safix-sops-file`) |
| `age-dotenv` | [Real store](../../guides/age-dotenv.md) | `age` 1.3.2 | All four; writing needs the file's full recipient list | The whole file on standard input and output of `age` | A comment line in the same file | Real tool (`safix-age-dotenv`) |
| `gopass` | [Real store](../../guides/gopass-and-passage.md) | `gopass` 1.17.4 | All four | The whole entry on standard input | The entry `<path>.safix-sync-state` | Real tool over GnuPG (`safix-pass-tree-cli`) |
| `passage` | [Real store](../../guides/gopass-and-passage.md) | `passage` 1.7.4a2 | All four | The whole entry on standard input | The entry `<path>.safix-sync-state` | Real tool (`safix-pass-tree-cli`) |
| `ejson` | [Real store](../../guides/ejson.md) | `ejson` 1.6.0 | `ejson-to-safix` | Standard output of `ejson decrypt`, which holds every value of the file | None | Real tool (`safix-ejson-cli`) |
| `kubernetes` | [Experimental: real client](../../guides/kubernetes.md) | `kubectl` 1.37 | All four | A manifest or merge patch on standard input | The Secret `<secret>.safix-sync-state`, under the same key | Real client, double: the test answers as the API server (`safix-kubernetes-cli`); no cluster was run |
| `macos-keychain` | [Experimental: imitation](../../guides/macos-keychain.md) | `/usr/bin/security`, from Apple's Security-61901.120.67 source | All four | A command on the standard input of `security -i`, the value in hexadecimal | The item whose service is `<service>.safix-sync-state` | Stand-in; never run on a Mac |
| `setec` | [Experimental: imitation](../../guides/setec.md) | `setec`, from its source at commit bc168fdb2362 | All four | Standard input of `setec put` | The secret `<name>.safix-sync-state` | Stand-in; never run against a server |
| `openbao` | [Real store](../../guides/secret-servers.md) | `bao` 2.7.2 | All four | Standard input, as `<key>=-` | The secret `<name>.safix-sync-state`, under the same key | Client and development server with a private CA and namespace (`safix-openbao-cli`) |
| `hashicorp-vault` | [Experimental: imitation](../../guides/secret-servers.md) | `vault`, from its documentation for 2.x | All four | Standard input, as `<key>=-` | The secret `<name>.safix-sync-state`, under the same key | Stand-in |
| `aws-secrets-manager` | [Experimental: real client](../../guides/secret-servers.md) | `aws` 2.36.31 | All four | Standard input, read by the client as `file:///dev/stdin` | The secret `<name>.safix-sync-state` | Real client, double: moto 5.2.3 (`safix-aws-cli`) |
| `aws-parameter-store` | [Experimental: real client](../../guides/secret-servers.md) | `aws` 2.36.31 | All four | Standard input, read by the client as `file:///dev/stdin` | The parameter `<name>.safix-sync-state` | Real client, double: moto 5.2.3 (`safix-aws-cli`) |
| `google-secret-manager` | [Experimental: imitation](../../guides/cloud-secret-stores.md) | `gcloud` 591.0.0 | All four | Standard input, as `--data-file=-` | The secret `<name>-safix-sync-state` | Stand-in |
| `azure-key-vault` | [Experimental: imitation](../../guides/cloud-secret-stores.md) | `az` 2.91.0 | All four | Standard input, read by the client as `--file /dev/stdin` | The secret `<name>-safix-sync-state` | Stand-in |
| `scaleway-secret-manager` | [Experimental: imitation](../../guides/cloud-secret-stores.md) | `scw` 2.62.0 | All four | Standard input, read by the client as `data=@/dev/stdin` | The secret `<name>-safix-sync-state` | Stand-in |
| `doppler` | [Experimental: real client](../../guides/doppler-and-infisical.md) | `doppler` 3.77.1 | All four | Standard input of `doppler secrets set <NAME>` | The secret `<NAME>_SAFIX_SYNC_STATE` | Stand-in; the real client was run by hand against a local one for the API |
| `infisical` | [Experimental: real client](../../guides/doppler-and-infisical.md) | `infisical` 0.44.2 | All four | Standard input, read by the client through a link to `/dev/stdin` | The secret `<NAME>_SAFIX_SYNC_STATE` | Stand-in; the real client was run by hand against a local one for the API |
| `fly` | [Experimental: real client](../../guides/fly-secrets.md) | `curl` 8.3.0 or later, with the Machines API document 1.0 | `backup` | The request body, in the configuration `curl` reads on standard input | None | Real `curl` against a local HTTP server |
| `cloudflare` | [Experimental: real client](../../guides/cloudflare-secrets-store.md) | `curl` 8.3.0 or later, with the API reference 4.0.0 | `backup` | The request body, in the configuration `curl` reads on standard input | None | Real `curl` against a local HTTP server |
| `cloudflare-worker` | [Experimental: imitation](../../guides/cloudflare-worker-secrets.md) | `curl` 8.3.0 or later, with Cloudflare's published API schema | `backup` | The request body, in the configuration `curl` reads on standard input | None | Stand-in for the service |
| `vercel` | [Experimental: real client](../../guides/vercel-environment-variables.md) | `curl` 8.3.0 or later, with Vercel's OpenAPI document | `backup` | The request body, in the configuration `curl` reads on standard input | None | Real `curl` against a local HTTP server |
| `gitlab` | [Experimental: imitation](../../guides/gitlab-variables.md) | `curl` 8.3.0 or later, with GitLab's source of 2026-12-28 | `backup`, `gitlab-to-safix` | The request body, in the configuration `curl` reads on standard input | None | Imitated API and client; shared HTTP transport tested separately |
| `heroku` | [Experimental: imitation](../../guides/heroku-config-vars.md) | `curl` 8.3.0 or later, with the Platform API reference, version 3 | All four | The request body, in the configuration `curl` reads on standard input | The config var `<NAME>_SAFIX_SYNC_STATE` | Imitated API and client; shared HTTP transport tested separately |

A read crosses on the command's standard output on every target that reads a value, except `macos-keychain`, where `security` prints it on standard error.
Which fields each target carries is in [Declaration options](../declarations.md#the-other-store-targets), and the `safix.toml` table of each is in [Declaration file](../declaration-file.md#target-and-targetmappingsid).

### What support covers

For the nine targets labelled **Real store**, the checks use the named client and an isolated store.
A supported mapping uses the declared address, not an item's label or a remembered location.
Moving an item leaves its old address absent: an import cannot follow it, and a push may create a new item there.
Where a search finds multiple items, sync refuses to choose one.
A supported write must preserve the bytes; a known lossy conversion is refused before changing the destination.
Sync checks what the store accepted before reporting success.
A refusal after a write does not roll it back.
After a lost reply, check both copies with `safix audit` before retrying.
See [Concurrent edits](#concurrent-edits) for the limits of that check.

Safix waits up to two minutes per store command when standard error is a terminal, so you can answer a prompt or touch a hardware key.
With standard error redirected, each command has five seconds, except `keepassxc-cli`, which has thirty seconds for databases with slow key derivation.
The first timeout stops further calls to that store in the run.
Check for a prompt or an unavailable service before retrying.
For `sops-file` and `age-dotenv`, a timed-out client works only on an unpublished candidate; `ejson` only reads.

Build `checks.<system>.safix-supported-stores` to get a tab-separated table of target, case, platform and result.
It covers absent, create, unchanged, change and conflicting edits in each supported mode.
For byte cases, `exact` means an independent read agreed and `refused before write` means the store's write command was not called.
The client boundary tests interrupt the real client or simulate read-only, disk-full and lost replies there; they do not fill a disk or simulate a power failure.
The checks watch client arguments, environment, command output and leftover scratch files for the test value.
Linux stages the test credentials on tmpfs; macOS uses a private disk-backed test directory removed at teardown.

### Installing the clients without Nix

Install Git, age and SOPS as well as the client in this table.
These are package names, not commands to run as root.
A dash means the distribution does not supply that client in the repositories used for the check.

| Target | Debian 13 | Fedora 45 | Alpine 3.25 | Homebrew |
| --- | --- | --- | --- | --- |
| `keepassxc` | `keepassxc` | `keepassxc` | `keepassxc` | `keepassxc` cask |
| `pass` | `pass`, `gnupg` | `pass`, `gnupg2`, `util-linux` | `pass`, `gnupg` | `pass`, `gnupg` |
| `gopass` | — | `gopass` | `gopass` | `gopass` |
| `passage` | — | — | `passage` | — |
| `secret-service` | `libsecret-tools`, `gnome-keyring` | `libsecret`, `gnome-keyring` | `libsecret`, `gnome-keyring` | Linux only |
| `openbao` | — | `openbao` | `openbao` | `openbao` |
| `sops-file` | — | — | `sops` | `sops` |
| `age-dotenv` | `age` | `age` | `age` | `age` |
| `ejson` | — | — | — | — |

For an unpackaged client, use its upstream release: [gopass](https://github.com/gopasspw/gopass/releases), [passage](https://github.com/FiloSottile/passage), [OpenBao](https://github.com/openbao/openbao/releases), [SOPS](https://github.com/getsops/sops/releases) or [EJSON](https://github.com/Shopify/ejson/releases).
On Fedora 45, `pass` 1.7.4 can loop indefinitely when `getopt` is missing.
Install `util-linux` before running `pass init`.
Debian's `passage` is a game, not a password manager.
On macOS put `/Applications/KeePassXC.app/Contents/MacOS` on `PATH` for `keepassxc-cli`.
On Linux `secret-tool` needs a running session bus and an unlocked provider.

The oldest versions exercised across the package and pinned checks are KeePassXC 2.7.10, pass 1.7.4, gopass 1.17.4, passage 1.7.4a2, libsecret 0.21.7, GNOME Keyring 48.0, OpenBao 2.6.6, SOPS 3.12.2, age 1.2.1 and EJSON 1.6.0.
These are observations, not minimum version checks.
Debian and Fedora use the upstream SOPS 3.13.3 executable for the mapping check.
The package check runs the standalone command with `safix.toml`; `safix-store-host` runs the same `age-dotenv` mapping through a flake in a NixOS VM or with the package selected by a nix-darwin configuration, without activating that configuration.

### Checking earlier writes

If you used 0.10, run `safix audit` before syncing again.
See [Check values synced by 0.10](../../guides/upgrading-to-0-11.md#check-values-synced-by-010) for the affected mappings and how to repair them.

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

When the selected mappings name one safix entry on more than one store, on any targets but `clan`, an `across stores:` table follows every target's section: one block per entry, one line per mapping, saying whether that store `agrees` with safix, `differs`, `holds nothing`, has `fields differ`, or is `unreadable`.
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
Each target's own refusals are in [Refusal codes](../refusals.md#the-clan-bridge), from the clan bridge to the secret servers and cloud secret stores.

## sync

```text
safix sync [<target>] [<mapping>...] [--direction <value>] [--dry-run] [--json]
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

A two-way mapping remembers the last agreed state: on the clan target in a companion safix entry, and on every other target that serves the mode in the store itself, in a companion beside the mapped address, a hidden field of the item or the mapped file, as [the table above](#the-targets-at-a-glance) says for each.
On every store target that memory is one line, `safix-sync-v2 m=19456,t=2,p=1 <salt> <hash>`: an Argon2id hash of the agreed value under a salt of its own, kept in the store and never in the repository.
It is written only by a run that writes a side of the mapping, and a `safix-sync-v1 <sha256>` line from a release before 0.7.0 is read as it is until such a run replaces it.
A line that does not read is refused with `safix::sync_memory_unreadable` where the two sides differ.
The clan target keeps its own line in the companion entry, encrypted to the same audience as the entry it is about.
Deleting a companion is safe and returns the mapping to bootstrap: only an empty side is written until the two agree again.

Every target but `clan` converges in one engine, and a run judges every selected mapping of one safix entry together, whichever of those targets it is declared on.
A store moved when it changed since its last agreement on a two-way mapping, or when a `<target>-to-safix` mapping names it and it differs from safix.
With one mover, or several holding the same value, safix takes that value once and every other mapping of the entry converges to it in the same run.
With movers holding different values, nothing is written for the entry and every mapping of it reports `conflict`, naming the mappings that moved; a `<target>-to-safix` mapping whose store would be left behind by the mover is reported the same way.
A mapping of the entry that could not be read withholds the entry's pull and pushes with `safix::sync_group_incomplete`, and a pull safix's write path refused withholds the pushes it would have fed with `safix::sync_group_pull_refused`.
A run narrowed to a target or to mappings judges only what it selected.
Every pull into safix is written before any push, and the pushes to one store are issued together.

The target-specific behaviour is summarised in `safix sync -h`; the targets with a section below are described there, and the first five in [Syncing password managers](../../guides/syncing-password-managers.md): on the clan target, clan's own command reads and writes each value, and a mapping whose clan generator clan considers outdated is refused; the KeePassXC target refuses a value carrying a newline, because `keepassxc-cli` reads a password as one line; the `pass` target writes the value then a field block of `login:`, `url:`, `notes:` and `tags:` lines; the Bitwarden target unlocks and never logs in, refreshes once before the first read, and addresses an item by folder and name; the 1Password target uses the operator's session and signs nothing in.

### Options

```text
--direction clan-to-safix|safix-to-clan|two-way
                     narrow the clan target to mappings declared with that direction
--dry-run            show the proposed changes without writing either side
--json               print what each mapping did as one sync/1 document
```

With `--dry-run`, the reported actions are proposals and JSON adds `"dry_run": true`.
The command reads the real stores and can ask for access.
It writes no values, fields or agreement records and makes no commit.
A preview can report a conflict, but cannot test write permissions, free space or changes made after its reads.
A real run imports from clan before checking other stores.
If a proposed clan import would change a value or field source, the preview reports the dependent store mapping as `not judged` and exits unsuccessfully.
Review and run the clan sync first, then preview the remaining mappings.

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

### Concurrent edits

OpenBao checks the version as part of the write.
For KeePassXC, pass, gopass, passage and Secret Service, safix reads the item again before replacing it.
For sops-file and age-dotenv it compares the document with the one it read and checks the ciphertext before replacing the file.
These checks refuse detected changes, but another writer can still win the race after the last check.
Run `safix audit` after an interruption or a contested write, then reconcile the copies before retrying.

## The secret-service target

```text
safix audit secret-service [<mapping>...] [--json]
safix sync secret-service [<mapping>...] [--json]
```

Compares or converges `flake.safix.secretService.mappings` with items in the Secret Service on the session bus, through libsecret's `secret-tool`.
An address is the mapping's attributes, written `name=value`, sorted and space-separated, such as `account=alice service=grafana`.
Writes require non-empty UTF-8 without NUL and at most 8192 bytes, including any final newline.
This limit belongs to the input buffer of `secret-tool`, not the keyring or the read path.

Safix waits up to five seconds for each keyring call in the background or two minutes when standard error is a terminal.
The first timeout stops further calls to the keyring.
Before a background write, safix checks whether the default collection is locked if `gdbus` is available and the provider publishes that property.
A locked default collection does not prevent a read from another collection.
An unanswered opening search refuses with `safix::secret_service_unreachable`.
If a write times out, check `safix audit secret-service` before retrying: the keyring might already hold the new value.
KeePassXC exposes six database fields alongside an item's attributes: `Uuid`, `Path`, `Title`, `UserName`, `URL` and `Notes`.
Where the item path confirms the entry UUID, safix excludes these generated fields from the extra-attribute check.
Other undeclared attributes still block a write.
Each mapping is then read with `secret-tool search --all` and `secret-tool lookup`, and written with `secret-tool store`, the value on standard input.
Every item written is read back.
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
All four fields are carried, in the layout [the `pass` target](../../guides/syncing-password-managers.md#pass) writes.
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
`ejson encrypt` rewrites a whole file in place without checking which version it replaces.
Use `sops-file` or `age-dotenv` for a file that safix must update.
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
The patch carries the `resourceVersion` this run read, so a Secret another writer changed, created or removed in between is refused with `safix::store_moved` and left as it is.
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

## Secret servers and cloud secret stores

```text
safix audit [openbao|hashicorp-vault|aws-secrets-manager|aws-parameter-store] [<mapping>...] [--json]
safix sync [openbao|hashicorp-vault|aws-secrets-manager|aws-parameter-store] [<mapping>...] [--json]
```

Both subcommands take these targets the way they take the password managers', with the modes `<target>-to-safix`, `safix-to-<target>`, `two-way` and `backup`; see [Syncing to secret servers and cloud secret stores](../../guides/secret-servers.md).
Before any mapping is read the client is checked to be authenticated (`bao token lookup`, `vault token lookup`, `aws sts get-caller-identity`), and a client that is not is refused with `safix::secret_store_signed_out`, a sealed server with `safix::secret_store_sealed`; safix runs neither a login nor an unseal.
The client must verify the server certificate over HTTPS.
OpenBao uses `BAO_SKIP_VERIFY` when set, otherwise `VAULT_SKIP_VERIFY`; Vault uses `VAULT_SKIP_VERIFY`.
Before token lookup safix refuses a setting other than an empty string, `0`, `f`, `F`, `false`, `False` or `FALSE`.
Unset the switch and point `BAO_CACERT` or `VAULT_CACERT` at the trusted CA certificate instead.

A value reaches the client on standard input as `kv put` or `kv patch` with `<key>=-`, and every write carries `-cas` with the version this run read, so a secret another writer changed in between is refused with `safix::secret_store_moved` and kept.
A change patches the mapped key and keeps the secret's other keys.
No mode deletes, destroys or rolls back a version; the versions a write supersedes stay readable in the store.
On the two AWS targets a value reaches `aws` as `file:///dev/stdin`, a value holding a carriage return is refused with `safix::secret_store_value_altered` because the CLI's text-mode reader would turn it into a newline, a create fails where the name exists, and a change is preceded by a recheck of the version this run read, which narrows a race with another writer without closing it.
On all four targets every write is read back by the version it made, and one that does not return the value sent is refused with `safix::secret_store_write_unverified`.
A write to Parameter Store runs with `AWS_MAX_ATTEMPTS=1`, because the service cannot tell a request the CLI repeats from a second write.
`audit` lists the secrets under the declared `prefix` that no mapping declares as lingering, and leaves out the companion secrets named `<path>.safix-sync-state`, where a two-way mapping keeps its last agreement.

The refusals are in [Refusal codes](../refusals.md#secret-servers-and-cloud-secret-stores).

## Google, Azure and Scaleway secret stores

```text
safix audit [google-secret-manager|azure-key-vault|scaleway-secret-manager] [<mapping>...] [--json]
safix sync [google-secret-manager|azure-key-vault|scaleway-secret-manager] [<mapping>...] [--json]
```

Both subcommands take these targets with the modes `<target>-to-safix`, `safix-to-<target>`, `two-way` and `backup`; see [Syncing to Google, Azure and Scaleway secret stores](../../guides/cloud-secret-stores.md).
Before any mapping is read the client is checked to be authenticated (`gcloud auth list`, `az account show`, `scw secret secret list`), and a client that is not is refused with `safix::secret_store_signed_out`; safix never logs in.

A value reaches `gcloud` as `--data-file=-`, `az` as `--file /dev/stdin --encoding utf-8` and `scw` as `data=@/dev/stdin`, each reading standard input.
On `azure-key-vault` a value holding a carriage return is refused with `safix::secret_store_value_altered` and one that is not UTF-8 with `safix::secret_store_value_not_text`; the other two carry any bytes up to 65536.
None of the three services accepts a condition on a new version, so a change is preceded by a recheck of the version this run read, which narrows a race with another writer without closing it.
Every write is read back by version, and one that does not return the value sent is refused with `safix::secret_store_write_unverified`.
No mode deletes, disables, recovers or purges anything; the versions a write supersedes stay readable in the store.
`audit` lists the secrets under the declared `prefix` that no mapping declares as lingering, and leaves out the companion secrets named `<name>-safix-sync-state`, where a two-way mapping keeps its last agreement.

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

## Fly.io app secrets and Cloudflare Secrets Store

```text
safix audit [fly|cloudflare] [<mapping>...] [--json]
safix sync [fly|cloudflare] [<mapping>...] [--json]
```

Neither service returns a stored value, so `backup` is the only mode: `sync` creates a name the app or store does not have, by a request the service refuses where the name exists, and refuses a name that is there with `safix::secret_store_name_exists`; any other mode is refused at evaluation and with `safix::store_mode_refused`.
`audit` lists the names of each app or store a mapping names: a declared name that is absent is `diverged`, one that exists is `unjudgeable` because its value cannot be compared, and a name no mapping declares is lingering.
Both run `curl` 8.3.0 or later, which reads the token from `FLY_API_TOKEN` or `CLOUDFLARE_API_TOKEN` itself; no token, or one the service refuses, is `safix::secret_store_signed_out`, and an older `curl` is `safix::secret_store_client_too_old`.
The value is in the request body `curl` reads on standard input.
After a create that fails for any reason but an existing name, the run sends that service no further create.
A created secret reaches an app or a Worker with its next deploy; see [Copying a value into Fly.io app secrets](../../guides/fly-secrets.md) and [Copying a value into Cloudflare Secrets Store](../../guides/cloudflare-secrets-store.md).

## Vercel environment variables

```text
safix audit vercel [<mapping>...] [--json]
safix sync vercel [<mapping>...] [--json]
```

Everything in the section above holds here too, with the token in `VERCEL_TOKEN`: `sync` creates a sensitive variable the project does not have, and refuses one it has.
A variable is the same one where the name and the branch, or the lack of one, agree and one environment is shared.
A listing that says variables are left out, or does not say whether it is whole, leaves every mapping of the project unjudged.
A created variable reaches the project with its next deployment; see [Copying a value into Vercel environment variables](../../guides/vercel-environment-variables.md).

## Cloudflare Workers

```text
safix audit cloudflare-worker [<mapping>...] [--json]
safix sync cloudflare-worker [<mapping>...] [--json]
```

`backup` is the only mode: `sync` adds a secret the Worker does not have to a new version of it and deploys nothing.
The report names the version and prints the `wrangler versions deploy` command that deploys everything the run staged there; under `--json` they are in the mapping's `staged`.
The Worker's latest version has to be the only one deployed, or the mapping is refused with `safix::worker_version_undeployed`.
A name in the deployed version is refused with `safix::secret_store_name_exists`, one in the latest version alone with `safix::worker_secret_staged`, and one another kind of binding has with `safix::worker_binding_exists`; `audit` reports each of the three as `unjudgeable`, and a name in neither as `diverged`.
A version that another writer's change got into is refused with `safix::worker_stage_conflict`, and one safix cannot confirm with `safix::worker_stage_unconfirmed`; do not deploy the first, and look before you deploy the second.
Until the version is deployed, `wrangler secret put` is refused for the Worker, and the Worker's next upload inherits the secret.
See [Staging a Cloudflare Worker's secret](../../guides/cloudflare-worker-secrets.md).

## GitLab CI/CD variables

```text
safix audit gitlab [<mapping>...] [--json]
safix sync gitlab [<mapping>...] [--json]
```

Compares `flake.safix.gitlab.mappings` with variables of GitLab projects and groups, creates the absent ones and pulls from the others.
An address is `projects/<project>#<key>@<environment scope>`, or `groups/<group>#…`.

`backup` creates a variable by a request GitLab refuses where the key and scope are taken; `gitlab-to-safix` reads.
`safix-to-gitlab` and `two-way` are refused at evaluation and with `safix::store_mode_refused`, because GitLab replaces a value without a condition and keeps no earlier one.
A variable is created raw, with the declared `protected`, `masked` and `hidden`; GitLab's answer is held to the declaration and the value is read back, and what differs is `safix::store_write_contested`.
A hidden variable is created and never compared: `audit` reports it as `unjudgeable`.
A value GitLab would not mask is refused before it is sent.
`audit` lists the variables under the declared `prefix` that no mapping declares as lingering, and names none where any page of the list fails.
`curl` 8.3.0 or later reads the token from `GITLAB_TOKEN` itself.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with GitLab CI/CD variables](../../guides/gitlab-variables.md).

## Heroku config vars

```text
safix audit heroku [<mapping>...] [--json]
safix sync heroku [<mapping>...] [--json]
```

Compares or converges `flake.safix.heroku.mappings` with single config vars of Heroku apps, in all four modes.
An address is `<app>/<NAME>`.

A sync that writes restarts the app, because Heroku makes a release for every change; the mapped vars of one app are set in one change.
A change carries `If-Match` with the `ETag` of a read made just before it, and a var that changed after this run compared it is refused with `safix::store_moved`.
The app's newest release is read before and after a change, and a change of another writer's that was replaced is `safix::store_write_contested`, naming the release that still holds it.
Every change is read back, and no var is removed.
A read returns every var of the app; only mapped ones are compared or named.
A two-way mapping remembers its last agreement in the config var `<NAME>_SAFIX_SYNC_STATE`, set in one change with the value, and in a change and a restart of its own after a pull.
`curl` 8.3.0 or later reads the token from `HEROKU_API_KEY` itself.
The refusals are under [Registered store targets](../refusals.md#registered-store-targets); the guide is [Syncing with Heroku config vars](../../guides/heroku-config-vars.md).
