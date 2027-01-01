---
title: "Reading from Keeper"
---

> **Experimental:** `keeper`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to pull a password from Keeper into a safix entry and keep checking that the two agree.
safix reads through Keeper Commander, the `keeper` command.
The conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## The one mode

`keeper-to-safix` is the only mode.
Commander writes a password as `password=<value>` in an argument vector, from a file of commands, or on the standard input its own login prompts read, so no write keeps the value private.
`safix-to-keeper`, `two-way` and `backup` all need one, so evaluation refuses them, and so does `safix sync` if a declaration reaches it some other way.

## Before you start

You need `keeper` on `PATH`, or named by `SAFIX_KEEPER`.
The nixpkgs safix pins does not provide it, so it has to come from elsewhere, such as the `keepercommander` package on PyPI installed in an environment of its own.
safix's rules were read in version 18.2.1.

Commander has to log in on every command without asking, which it calls a persistent login.
Set it up once in its shell:

```console
$ keeper shell
My Vault> login alice@example.com
My Vault> this-device register
My Vault> this-device persistent-login on
```

A persistent login lets anyone who can read your Commander configuration open your vault, until you turn it off or it times out.
safix never logs in for you and never reads or stores that configuration.

## A mapping

```nix
{
  flake.safix.keeper.mappings.grafana = {
    mode = "keeper-to-safix";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    keeper = {
      uid = "AAAAAAAAAAAAAAAAAAAAAA";
      fields.username = "alice@example.com";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#keeper"
[keeper.mappings.grafana]
mode = "keeper-to-safix"
safix = { user = "alice", name = "grafana-password" }
keeper = { uid = "AAAAAAAAAAAAAAAAAAAAAA", fields = { username = "alice@example.com" } }
```

A record is named by its UID, the 22 characters `keeper search grafana` prints beside its title.
A title is refused, because Commander matches titles by part.
`fields` may name `username`, `url` and `notes`; a difference is reported by name, and safix cannot write it.

## Running it

```sh
safix audit keeper
safix sync keeper grafana
```

Each record is one `keeper` command, and each command logs in and downloads the vault again, so a run over many records is slow.

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_mode_refused` | a mapping declares `safix-to-keeper`, `two-way` or `backup`, which evaluation refuses first; at run time `keeper` is not run |
| `safix::manager_signed_out` | Commander has no account configured, or its persistent login needs an answer |
| `safix::manager_unavailable` | `keeper` could not be run; install it or set `SAFIX_KEEPER` |
| `safix::manager_item_ambiguous` | Commander knew no record by the UID and printed what matched it as part of a title: another record, a folder, a team, or several of them |
| `safix::manager_item_absent` | nothing matches the UID, or the record holds no password |
| `safix::manager_command_failed` | the vault does not let this account view the password, which Commander prints as `******`, or Commander failed for another reason; its words are printed |

Evaluation also refuses a UID that is not 22 characters of a UID's alphabet, and the `tags` field.
A password that is exactly six asterisks cannot be told from the mask and is refused as one.

safix runs `keeper --skip-scan get --format json --legacy -- <uid>` once per mapping and nothing else.
It runs it from `/`, never from your repository: Commander runs a file named like its command, here `get`, as a script of vault commands when it finds one in the working directory, and takes a `config.json` there for your configuration.
Reading a record adds an `open_record` event to your account's audit log.
Records no mapping declares are not reported, because a mapping names no folder.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_KEEPER` | The `keeper` to run instead of the one on `PATH` |
| `KEEPER_CONFIG_FILE` and Commander's own variables | Inherited unchanged; give `KEEPER_CONFIG_FILE` an absolute path, since Commander runs from `/` |

## What was not observed

The commands and their output were read in Commander 18.2.1's source.
Two things were seen on the 18.2.1 package itself, once and by hand: its refusal with no account configured, and the JSON of its `get` over records put in its cache, masked password included.
Nothing was run against a Keeper account, so a persistent login, one that has expired and what a login prints were not observed.
No check of this repository runs `keeper`; the stand-in the tests use is held to the source alone.
