---
title: "Syncing with LastPass"
---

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

safix never logs in and never sees your master password.
It checks that the agent holds the key with `lpass status --quiet`, then refreshes the local copy with `lpass sync`, before it decrypts anything of its own.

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

`lastpass.name` is the account's full name, `<folder>/<name>`, as `lpass show` prints it.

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

Every call sets `LPASS_ASKPASS=false`, so a client that lost its key fails instead of reading the piped value as a master password.

## Where the agreement lives

A two-way mapping remembers its last agreement as the password of a companion account named `<name>.safix-sync-state` in the same folder.
LastPass refuses custom fields on site accounts, so there is nowhere on the account itself to keep it.
Leave the companion account in place: removing it makes the next two-way run treat both sides as unagreed.

## What it refuses

- A name that matches several accounts, or whose one match has a different full name, because `lpass` also matches bare names and ids.
- A name made of digits alone, because `lpass` reads it as an account id.
- A name ending in `/`, which names a folder.
- The `tags` field, because LastPass has no tags.
- A signed-out client, naming `lpass login`, and a failed `lpass sync`, before any safix value is decrypted.

Nothing is ever deleted, moved or renamed: safix runs `status`, `sync`, `show`, `ls` and `edit` and nothing else.

## What was not observed

The commands and their output were read in `lpass` 1.6.2's own source and driven against the mock server that `lpass` ships for its own tests.
Behaviour against the LastPass service itself, such as shared folders, was not observed.
