---
title: "Syncing to password managers"
---

> **Experimental:** `clan`, `bitwarden`, `1password`.
> These targets may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a declared entry and one entry in another store from drifting apart.
At the end a mapping names both sides, `safix audit` tells you whether they agree, and `safix sync` converges the one that has not moved.

Mappings are declared in nix, in a flake-parts module of the declaring flake, or in a `safix.toml`; [In safix.toml](#in-safixtoml) shows the second.
The clan bridge is declared in nix alone, and a `safix.toml` refuses `[bridge]` with `safix::declaration_field_refused`.

## A mapping

A mapping is a declared relationship.
It names one safix entry, one address in the target's own store, and the mode the two converge under.

```nix
{
  flake.safix.keepassxc.mappings.grafana = {
    mode = "two-way";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    kdbx = {
      path = "alice/grafana";
      fields = {
        username = "alice@example.com";
        url = "https://grafana.example";
        notes = "where this credential came from";
      };
    };
  };
}
```

The mapping's identifier is its own name and belongs to neither endpoint.
It is the word you pass to narrow a run, and an identifier colliding with a target's own keyword is refused at evaluation.

## The modes

A mode is written as its two endpoints in the order the value moves, using `safix` and the target's word.
clan takes the first three; the other targets take all four, except where a store's own command cannot serve one, which is refused at evaluation.

| mode | what it does |
|---|---|
| `<target>-to-safix` | the safix entry converges to the target's value |
| `safix-to-<target>` | the target converges to the safix entry's value |
| `two-way` | converges toward whichever side changed since the last agreement |
| `backup` | writes safix's value where the target holds none, and never overwrites one that differs |

A public output of a generator can be mapped with `safix-to-<target>` or `backup`, which copy its plaintext file into the store.
Evaluation refuses the other two modes for it, because only its generator writes it.

So `clan-to-safix` moves a value out of clan and into a safix entry, and the same pair with the endpoints swapped moves it the other way.

Every run reads both sides before it writes either, so a mapping whose sides agree is not written and not committed.

## How a conflict is judged

The last agreement is remembered beside the mapped entry, as one line holding a format tag, the cost of a hash, a random salt, and a slow hash of the agreed value.
A run whose two sides agree does not rewrite it, and it never reaches safix's own plaintext trees.
Where the two sides differ and the line is damaged, or a newer safix wrote it, the mapping is refused as [`safix::sync_memory_unreadable`](../reference/refusals.md) and nothing is written for it.

Where the target can hold a hidden field on the item itself, that memory lives there.
On a SOPS or age-encrypted dotenv file it is in the file, encrypted with the rest.
Elsewhere it is a companion entry named for the mapped one plus a reserved suffix.
Deleting a companion is safe and returns the mapping to bootstrap.

A conflict is a finding and never a guess.
Where both sides have moved since the last agreement, nothing is written, and the report names the two one-way modes that each resolve it.

## One entry in several stores

Map the same safix entry to more than one store, on any targets but clan, and safix is the hub between them: one `safix sync` judges every mapping of that entry together.

```nix
{
  flake.safix.keepassxc.mappings.api = {
    mode = "two-way";
    safix = { user = "alice"; name = "api-token"; };
    kdbx.path = "alice/api";
  };
  flake.safix.bitwarden.mappings.api-bw = {
    mode = "two-way";
    safix = { user = "alice"; name = "api-token"; };
    bitwarden.item = "api";
  };
  flake.safix.onepassword.mappings.api-op = {
    mode = "two-way";
    safix = { user = "alice"; name = "api-token"; };
    onepassword = { vault = "Private"; item = "api"; };
  };
}
```

Change the item in Bitwarden on your phone and run `safix sync`: the one run pulls the new value into safix and writes it to the KeePassXC entry and the 1Password item.

```text
api  alice.api-token -> safix/alice/api  two-way  updated
api-bw  api -> alice.api-token  two-way  pulled
api-op  alice.api-token -> Private/api  two-way  updated
```

A store moved when it changed since its last agreement on a two-way mapping, or when a `<target>-to-safix` mapping names it and it holds a value other than safix's.
There is no ranking of stores; the rules are these.

- One store moved, or several moved to the same value: safix takes that value once, and every other mapping of the entry converges to it in its own mode, in the same run.
- Two stores moved to different values: nothing is written for the entry, and every mapping of it reports `conflict` and names the mappings that moved.
- A `<target>-to-safix` mapping whose store would be left holding the old value is never written to, so it is a conflict as well, named with the store that moved.
- A mapping of the entry that could not be read withholds the whole entry, because its store may have moved too; each mapping that would have been written reports `safix::sync_group_incomplete` instead.

A run narrowed to a target or to named mappings judges only the mappings it selected, as if the others were not declared.
Run a bare `safix sync` to converge an entry across all of its stores.

`safix audit` prints the entry's stores side by side, after every target's own section:

```text
across stores:
  alice.api-token
    keepassxc  agrees         safix/alice/api  (api)
    1password  agrees         Private/api  (api-op)
    bitwarden  differs        api  (api-bw)
```

Each line says whether that store agrees with safix, differs, holds nothing, has a declared field that differs, or could not be read.
The table never changes the exit status, which the findings above it already decide.

## Many entries at once

A mirror writes the mappings for you: it selects entries by who holds them, by name and by delivery scope, and names an address template on each store.

```nix
{
  flake.safix.mirrors.work = {
    users = [ "alice" ];
    group = "oncall";
    names = [ "api-*" ];
    keepassxc = {
      mode = "two-way";
      kdbx.path = "{user}/{name}";
    };
    bitwarden = {
      mode = "two-way";
      bitwarden = { folder = "safix"; item = "{user}-{name}"; };
    };
  };
}
```

Every entry alice or a person in `oncall` holds whose name starts with `api-` gets a KeePassXC mapping and a Bitwarden mapping, named for example `work.alice.api-token`, and the hub judges the two together.
`safix sync keepassxc work.alice.api-token` narrows to one of them like any mapping.
An expansion that would reuse a hand-written mapping's name or address, or that a target's own rule refuses, fails evaluation naming the mirror.

`scopes = [ "deploy" ]` narrows a mirror to the entries a delivery scope lists, the same scope `safix run --scope deploy` reads.
Only entries the mirror's own people hold are selected, so a scope that also lists someone else's entry adds no mapping for it.

## In safix.toml

A project without nix declares the same mappings and mirrors in its `safix.toml`, with the option names in snake case.
This declares one mapping on each of KeePassXC, `pass`, Bitwarden and 1Password, and mirrors every `deploy-*` entry of alice's into `pass`:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#first-four"
[keepassxc]
database = "/home/alice/passwords.kdbx"

[keepassxc.mappings.grafana]
mode = "two-way"
safix = { user = "alice", name = "grafana-password" }
kdbx = { path = "alice/grafana", fields = { username = "alice@example.com" } }

[pass]
store = "~/.password-store"

[pass.mappings.api]
mode = "safix-to-pass"
safix = { user = "alice", name = "api-token" }
pass = { path = "alice/api" }

[bitwarden.mappings.api-bw]
mode = "two-way"
safix = { user = "alice", name = "api-token" }
bitwarden = { folder = "safix", item = "api" }

[onepassword.mappings.api-op]
mode = "two-way"
safix = { user = "alice", name = "api-token" }
onepassword = { vault = "Private", item = "api" }

[mirrors.deploys]
users = ["alice"]
names = ["deploy-*"]
pass = { mode = "safix-to-pass", pass = { path = "mirrored/{user}/{name}" } }
```

`safix sync pass` then pushes `api-token` to `alice/api` and each selected entry to `mirrored/alice/<name>`, and no `nix` program runs.
A mapping the target's rules refuse, which nix reports in a flake check, is refused when the file is read, with `safix::declaration_invalid`.
A mirror in `safix.toml` can name a `group` instead of `users`, or both.
It includes people in nested groups, not machines or services.
Use `names` and `scopes` to narrow the selection.

## What is never deleted

Nothing, on either side, in any mode.
Remove a mapping and its last value on the target stays until a person removes it, and the report says that nothing declares it.

## Fields

The far side also carries fields, which is everything beside the value that a store shows a person.

Each field is either a literal string or `{ entry = "<name>"; }` naming another entry of the mapping's own person, decrypted at run time rather than interpolated at evaluation.

Fields are declarations, so they have one author.
A pulling mode writes only the value into safix, because a safix entry is a placement with no slot for a URL.
A pushing mode writes the declared fields beside the value in the same write.
`backup` writes them only where it writes a value, and a two-way mapping's fields are push-only.

A field the target cannot carry is refused at evaluation, naming the target and the field.
A field whose source is another entry is a secret value, so a target whose only channel for that field is an argument vector refuses it as well.

## The refusals every target shares

Four are declared the same way everywhere, and the per-target lists below name only what is theirs:

- a mapping whose safix side does not resolve;
- a pull into a generator-produced value, because the generator is the author;
- two mappings writing one address on the target;
- a declared address carrying the reserved companion suffix.

All refusal codes are listed in [Refusals](../reference/refusals.md).

### clan

#### What it addresses

A var inside another flake, by the machine that owns it, the generator that produces it, and the file within that generator.

#### How it is declared

[`flake.safix.bridge.clanFlake`](../reference/declarations.md#flakesafixbridgeclanflake) holds the other side, and each mapping under [`flake.safix.bridge.mappings`](../reference/declarations.md#flakesafixbridgemappings) names `clan.machine`, `clan.generator` and `clan.file`.

This target spells its mode `direction`.

`clan.placement = "shared"` says the clan side is one var no machine owns, so `clan.machine` is refused and the runtime tries each machine clan lists until one resolves.

`safix sync clan` converges every mapping, naming mappings narrows the run, and `--direction` narrows it to mappings declared with that value.

#### What it can carry

Nothing beside the value.
A clan var is a file's bytes, and clan's own command offers no field beside it.

#### How it unlocks

Nothing of its own.
Every read and every write is clan's own command with the value on a pipe, so clan's credentials and backends apply unchanged.
safix runs one clan command per mapping, and for a shared mapping one per machine it tries, and clan keeps an unlocked identity for one command only.
An identity that prompts, such as an age plugin asking for a PIN or a touch, may therefore prompt once for every clan command a run makes.
A run started from a terminal gives clan that terminal to prompt on; this has not been observed against a real clan.

safix reads, writes, encrypts, decrypts and parses none of clan's stored files, and a consumer without clan's command cannot reach clan's side at all.

On a clan with `vars.settings.age.externalStore` set, clan reads its store from the directory `CLAN_AGE_STORE_DIR` names.
safix passes its own environment to clan unchanged, so that variable has to be exported in the shell that runs `safix sync clan`.
clan's commits then land in that store's repository, and nowhere when that directory is not a git repository.

#### What it refuses

Locally: one pair of endpoints declared both ways, and a mapping with no clan flake.

At transfer time: a clan side that does not resolve, refused in clan's own words, and a push out of an entry holding no value.

A push into a generator clan considers outdated is refused with no override, because clan's next routine generation would replace what was written without saying so.
The refusal names both remedies.

### keepassxc

#### What it addresses

A path inside an encrypted database on this machine, under a declared group.

#### How it is declared

[`flake.safix.keepassxc.database`](../reference/declarations.md#flakesafixkeepassxcdatabase) is a string rather than a nix path, because a path is copied into the world-readable store on every evaluation and this file is large.

[`flake.safix.keepassxc.group`](../reference/declarations.md#flakesafixkeepassxcgroup) is the group entries live under, [`flake.safix.keepassxc.yubikey`](../reference/declarations.md#flakesafixkeepassxcyubikey) names a challenge-response slot, and [`flake.safix.keepassxc.keyFile`](../reference/declarations.md#flakesafixkeepassxckeyfile) names a key file.

Each mapping addresses its entry through `kdbx.path` and declares its far side under `kdbx.fields`.

#### What it can carry

`username`, `url` and `notes`, as literals only.

`tags` is refused, because this store's command has no flag for one.
A field sourced from another entry is refused because the only channel here is an argument vector.

#### How it unlocks

With a composite key, asked for once per run on the terminal, and the run refuses before reading anything where there is none.

The password travels standard input, and so does every value.
The session's secret service is not a second way in, because the collection it publishes is its own exposed group.

#### What it refuses

A value carrying a newline, because the store's command reads a password as one line and nothing here trims the byte for you.

No database is created, no database key is changed, and no hardware slot is written under any flag.

### pass

#### What it addresses

A path under a store root, which is one gpg-encrypted file per entry.

#### How it is declared

[`flake.safix.pass.store`](../reference/declarations.md#flakesafixpassstore) is the store root, a string with `~` expanded by the runtime.
It reaches the store's command in the child's environment as a path and never as a value.

Each mapping names `pass.path` and its `pass.fields`.

#### What it can carry

All four fields, including a field sourced from another entry, because the whole record crosses on one pipe as a value followed by a trailing block of fields.

Multi-line passwords are allowed, including a final newline.

#### How it unlocks

Nothing of its own.
The store shells to gpg, so the unlock belongs to the ambient agent.

The preflight is that the store exists, and a locked or refusing agent is reported as exactly that rather than as a generic command failure.

#### What it refuses

Safix refuses an empty password or a record that would read back with different fields or password bytes.
For example, without a field separator a final `login: alice` line reads as a username, not part of the password.
Nothing here initialises a store or manages its recipients, because a store's own recipient file is its audience declaration.

### Installing the password manager clients

The standalone binary and the Nix module both run the client on your PATH, with the same account, options and limits.
Install the client for the target you use before running a timer or a command.

| System | Bitwarden (`bw`) | 1Password (`op`) |
|---|---|---|
| Debian | `nodejs` and `npm`, then `npm install -g @bitwarden/cli` | `1password-cli` from 1Password's Debian repository |
| Fedora | `nodejs` and `npm`, then `npm install -g @bitwarden/cli` | `1password-cli` from 1Password's RPM repository |
| Alpine | `nodejs` and `npm`, then `npm install -g @bitwarden/cli` | `1password-cli` from 1Password's Alpine repository on x86_64 |
| Homebrew | `bitwarden-cli` | `1password-cli` |
| Nixpkgs | `bitwarden-cli` | `_1password-cli` |

Follow the [Bitwarden CLI installation instructions](https://bitwarden.com/help/cli/) for a supported Node.js version or a standalone archive.
Follow [1Password's installation instructions](https://www.1password.dev/cli/get-started/) to configure the signing key and repository.
Check `bw --version` or `op --version` as the account that runs safix.

### bitwarden

#### What it addresses

An item the signed-in user can see, by folder and name.
Use a unique name within the folder across personal and organization items.
For each selected mapping safix asks the client to search by name, then checks the exact name and folder.
The search returns the whole item, so an unchanged mapping needs no second read.
The client can also return other items matching the search, including their passwords.
Use distinct names.
Neither `audit` nor `sync` lists the whole vault or folder to find unmapped items.
To find leftovers after removing a mapping, search the Bitwarden app for its old title or look in its folder.
On one Ubuntu runner, 50 unchanged Logins took 33 seconds with the standalone command against local Vaultwarden.
Allow for client startup time when setting a timer.
The folder belongs to the user, not the organization.
safix does not create organizations, grant collection access or select a collection for a new item.
For a shared credential, create the item in the intended collection first and check that you can edit it.
An inaccessible collection can look empty.

#### How it is declared

[`flake.safix.bitwarden.server`](../reference/declarations.md#flakesafixbitwardenserver) names a self-hosted server, and `null` means whatever server the operator's own client is configured against.

Each mapping names `bitwarden.folder`, `bitwarden.item` and `bitwarden.fields`.
The last agreement lives in a hidden custom field on the item.

#### What it can carry

`username`, `url` and `notes`, each as a literal or sourced from another entry, crossing as JSON on standard input in both directions.

`tags` is refused, because this store has no tag concept: folders and collections are the only grouping, and both are placements rather than labels.

#### How it unlocks

Run `bw login` yourself and complete any two-step challenge.
Check `bw status`, then run `safix audit bitwarden`.
If the client is locked, safix asks once on your terminal and locks it again when done.
It sends the password on standard input and passes the resulting session key to `bw` through `BW_SESSION`.
An expired session needs a fresh unlock.

For a short-lived job, provide an already unlocked session to that job alone.
Use the same account and private client directory that you used to sign in.
An API key alone does not unlock the vault.
If a timer or CI runner cannot obtain a fresh session without saving a password, run interactively instead.
Never use `--session` or put a master password in the job environment.

#### What it refuses

A blank title, because the client would return every item.

Two items of one name in one folder, reported as ambiguous rather than guessed at.

A declared server differing from the one the unlocked session reached.

A failed pre-read synchronisation, since a stale local copy would be compared as though it were the vault.

An absent item under a mode that needs one.

If another client changed the revision after the read, review `safix audit bitwarden` before retrying.
Bitwarden and 1Password cannot reliably distinguish an empty password from a missing one.
safix refuses an empty value before sending a write to either client.
The last refresh and the edit are separate requests, not a server lock.

### 1password

#### What it addresses

An item in a named vault.
safix excludes archived items even when your shell sets `OP_INCLUDE_ARCHIVE`.
Restore an archived Login before syncing it, or a push can create a new one under the same title.

#### How it is declared

[`flake.safix.onepassword.account`](../reference/declarations.md#flakesafixonepasswordaccount) is an account shorthand or sign-in address, and `null` means whatever account the command itself resolves.

Each mapping names `onepassword.vault`, `onepassword.item` and `onepassword.fields`.
The last agreement lives in a concealed field on the item.

#### What it can carry

All four fields, including a field sourced from another entry, because the whole item crosses as JSON on standard input.

safix never spells a `field=value` argument word, since this store's own documentation records that such assignments are logged in shell history.

An edit is a round-trip rather than a template: a write starts from the item's own JSON, replaces only the declared fields, the value and the memory, and writes the whole object back.
That does **not** protect passkeys.
[1Password warns](https://developer.1password.com/docs/cli/reference/management-commands/item/) that a JSON template edit overwrites a passkey, which may not appear in the JSON at all.
Use a dedicated Login and never add a passkey to it.
safix marks new items with the custom field `safix-created` set to `yes`.
The marker cannot detect a passkey added later.

Run `safix audit 1password` first.
An edit to an unmarked Login stops before either side changes, including a two-way import that would record agreement.
Reading, creating, and leaving an unchanged Login alone do not require consent.
Only if you accept possible loss for the specific mapping, set `onepassword.replaces_passkey = true` inside its TOML mapping table, or `onepassword.replacesPasskey = true;` in its Nix mapping.
For an inline TOML table, add `replaces_passkey = true` inside the existing `onepassword = { … }`.
If a passkey disappears, [restore the previous item version](https://support.1password.com/item-history/).

#### How it unlocks

Enable CLI integration in the desktop app or use `op signin`, then check `op whoami`.
Approve the desktop prompt before proceeding.
For a timer or CI, inject `OP_SERVICE_ACCOUNT_TOKEN` from the job's credential provider only for this command.
Grant read access to the named vault, plus write access for any mode that can edit it.
Use a separate vault, not the built-in Private vault in the interactive example.
Do not put the token in a declaration, shell history, or an environment file.
If limited, run `op service-account ratelimit` and wait until the reported reset.
After an interrupted or unconfirmed write, audit before retrying: the server may have accepted it.
The client checks a returned version before editing but cannot lock out a later concurrent change.

safix runs no sign-in of its own and passes no session token in an argument vector.
A signed-out run is refused before any mapping's safix side has been decrypted.

#### Budgeting a service account

The [daily allowance](https://developer.1password.com/docs/service-accounts/rate-limits/) covers **all service accounts** on the same 1Password account.
Individual and Families share 1,000 requests a day, Teams 5,000 and Business 50,000.
The smallest hourly allowance per token is 1,000 reads and 100 writes.
Check `op service-account ratelimit` before setting up a timer.

For N unchanged items in one vault, the imitation checks for one `whoami`, one `item list` and N `item get` calls by item and vault ID.
Using 1Password's [published command costs](https://developer.1password.com/docs/service-accounts/use-with-1password-cli/), budget N + 3 reads with a vault name, or N + 2 with a vault ID, plus the session check whose cost is not listed.
An edit of a versioned item adds six reads and one write: check the revision, edit by ID and read back.
A new item needs title lookups instead, including one after creation.
Allow extra for these, for retries after a failure and for other service accounts.
With a named vault the theoretical ceiling is 997 unchanged mappings a day **before** session checks, not a safe schedule.
Even with no changes, 50 mappings every hour cost at least 1,248 requests a day with a vault ID.
Start with one run a day, measure the change in usage and leave room for edits.

With `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` both set, safix treats 1Password Connect as read-only.
There `safix sync 1password` serves `1password-to-safix` alone and refuses every other chosen mapping with `safix::manager_mode_refused` before it runs `op`; `safix audit 1password` compares every mode, and neither reports items no mapping declares.
This was tested against a stand-in and not observed against a Connect server.

#### What it refuses

An absent vault, named as such rather than reported as a failed command.

An absent item under a mode that needs one.

No verb this target issues deletes anything.

### The other targets

[Compare every target](../reference/cli/password-managers.md#the-targets-at-a-glance) for its guide, modes, data transfer and test coverage.

## `audit` against `check`

`safix audit <target>` compares both sides of every declared mapping, or of the ones named after the target, and changes nothing on either side.

A mapping agrees when both sides hold the same bytes, and also when neither side holds a value yet, which is a relationship nobody has bootstrapped.

A divergence names the mapping, its two endpoints and the command that converges it, and never a value.
Where the values agree and a declared field does not, the report names the diverged field and not its content, because a note may itself be sensitive.

A mapping that could not be judged is reported as such rather than left out.

Alongside the findings, `audit` names every entry under the declared address space that no mapping accounts for.
That is information, and it never moves the exit status.

`audit` is a verb of its own rather than more rows in `safix check`.
`check` decrypts nothing and needs no target, while comparing a mapping's sides decrypts safix's side and runs the target's own command.
