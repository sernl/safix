---
title: "Syncing with LastPass"
---

> **Experimental:** `lastpass`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a safix entry and a LastPass site account from drifting apart.
At the end a mapping names both sides, `safix audit lastpass` tells you whether they agree, and `safix sync lastpass` converges the one that has not moved.
The modes, the conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## Before you start

You need `lpass`, the LastPass command-line client, on `PATH`, or named by `SAFIX_LPASS`.
Log in once yourself:

```sh
lpass login alice@example.com
```

safix never logs in, never sees your master password and never stores a LastPass credential.
Before it decrypts anything of its own it runs `lpass sync`, which needs the key and sends anything an earlier run queued, then `lpass ls --sync=now`, which fetches your vault when the service holds a newer copy than the one on disk.
A key kept with `lpass login --plaintext-key` works as well as one held by the agent.
Each account safix writes is changed in the local copy and then sent with `lpass sync`, which waits for the upload.

## A mapping

```nix
{
  flake.safix.lastpass.mappings.grafana = {
    mode = "two-way";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    lastpass = {
      name = "Infrastructure/grafana";
      fields = {
        username = "alice@example.com";
        url = "https://grafana.example";
      };
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#lastpass"
[lastpass.mappings.grafana]
mode = "two-way"
safix = { user = "alice", name = "grafana-password" }

[lastpass.mappings.grafana.lastpass]
name = "Infrastructure/grafana"
fields = { username = "alice@example.com", url = "https://grafana.example" }
```

`lastpass.name` is the account's full name, `<folder>/<name>`, as `lpass show` prints it.
`mode` is one of `safix-to-lastpass`, `lastpass-to-safix`, `two-way` and `backup`.
`fields` may name `username`, `url` and `notes`, each a literal or `{ entry = "<name>"; }` to read it from another of your entries.

## Running it

```sh
safix audit lastpass
safix sync lastpass grafana
```

The first compares both sides and writes nothing.
The second converges the `grafana` mapping, creating the account if the mode allows it and LastPass holds none.

## How the value crosses

Each field crosses on the standard input of its own `lpass edit --non-interactive` call, so no value is ever in an argument vector or an environment variable.
`lpass` keeps the bytes exactly: safix adds one newline, and `lpass` drops exactly one.
A multi-line value crosses whole.
A value holding a NUL byte is refused, because `lpass` would keep only the bytes before it.
A `url` that names no scheme is refused, because `lpass` would store it with `http://` in front and every later run would find it changed; both are refused before anything of the account is written.

Every call sets `LPASS_ASKPASS=false`, so a client that lost its key fails instead of reading the piped value as a master password.

## Where the agreement lives

A two-way mapping remembers its last agreement as the password of a companion account named `<name>.safix-sync-state` in the same folder.
LastPass refuses custom fields on site accounts, so there is nowhere on the account itself to keep it.

You will see the companion in your vault.
It holds one line beginning `safix-sync-v2`: the cost of a hash, a random salt, and an Argon2id hash of the value both sides last agreed on, and never the value itself.
A companion an earlier safix wrote begins `safix-sync-v1` and holds an unsalted SHA-256 digest; it still works, and the next run that records an agreement replaces it.

A hash is not nothing.
Anyone who can read the companion can hash a guess and compare, offline, and a match confirms the value.
The hash is slow on purpose, tens of milliseconds and 19 MiB of memory for each guess, and the salt means a guess is tested against one companion at a time.
Someone who can also read the mapped account gains nothing by that, because the account holds the value itself.
It helps someone who can read the companion and not the account, or the companion as it was before you changed the value.
LastPass can produce the first: by its manual, `lpass share limit` gives one member of a shared folder a list of the sites in it they may see, and that list can include the companion and leave out the account.
How much it helps depends on the value: a random 20-character password cannot be guessed this way, and a word with a digit can.

So share a folder that holds a two-way mapping whole, or limit the companion wherever you limit the account.
Where you cannot, or where a person chose the value, use a one-way mode, which writes no companion.
The hash carries no key: a key would have to be one more entry, shared with everyone who syncs the mapping, and safix does not keep one.
It is not replaced by the account's modification time either: `lpass` does not keep that time across a local change, printing `skipped` instead, so it cannot say which side moved.

If you delete the companion, the next two-way run cannot tell which side moved: where the two sides differ it reports a conflict and writes nothing, and where one side is empty it writes the other.
It never guesses.
Run `safix sync lastpass <mapping>` once with a one-way mode to settle the conflict, or make the two sides equal by hand, and the next two-way run records a new agreement.
`safix audit lastpass` reports a companion whose mapping is no longer declared as safix's own record, which is safe to remove.

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_signed_out` | `lpass sync` found no key it can use without asking: nobody logged in, or the agent lost the key; run `lpass login <your LastPass email>` |
| `safix::manager_refresh_failed` | `lpass ls --sync=now` could not fetch the vault, so the local copy may predate another device's change |
| `safix::manager_unavailable` | `lpass` could not be run; install it or set `SAFIX_LPASS` |
| `safix::manager_item_ambiguous` | the name matches several accounts, or its one match has a different full name, because `lpass` also matches bare names and ids |
| `safix::manager_item_absent` | a `lastpass-to-safix` or `two-way` mapping found no account, or one with no password |
| `safix::manager_change_refused` | the value or a field holds a NUL byte, or the `url` names no scheme |
| `safix::manager_command_failed` | `lpass` refused over one account; its words and its argument vector, which carries no value, are printed |

Evaluation also refuses a name that is empty, ends with `/`, is made of digits alone (which `lpass` reads as an account id) or ends with `.safix-sync-state`, and the `tags` field, because LastPass has no tags.

Nothing is ever deleted, moved or renamed: safix runs `sync`, `show`, `ls` and `edit` and nothing else.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_LPASS` | The `lpass` to run instead of the one on `PATH` |
| `LPASS_ASKPASS` | Set to `false` for every `lpass` child; your own setting is not passed on |
| `LPASS_HOME` and the rest of `lpass`'s own variables | Inherited unchanged, so `lpass` finds the session you logged in with |

## What was not observed

The commands and their output were read in `lpass` 1.6.2's own source, the version nixpkgs packages.
The behaviours safix depends on (one trailing newline dropped, several matches exiting zero, field edits refused on site accounts, the listing format, `lpass sync` leaving the local copy alone, the signed-out wording, the modification time lost by a local change) are driven against `lpass-test`, the same client built against the mock server its own test suite links, by the check `safix-lastpass-mock`, which also runs one two-way `safix sync lastpass` through that client.
Behaviour against the LastPass service itself was not observed: shared folders, read-only shares, password-reprompt accounts, and whether an upload the service rejects is reported, since `lpass sync` exits zero either way.
