---
title: "Copying a value into Fly.io app secrets"
---

> **Experimental:** `fly`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to copy a declared entry into a Fly.io app as a secret the app does not have yet, and how to replace it later yourself.
At the end a mapping names both sides, `safix sync fly` creates the secret once, and `safix audit fly` tells you whether the name is there.

Fly never returns a stored value outside the app's own Machines.
safix therefore cannot compare the value Fly holds with its own, pull it, or tell which side changed, and this target does less than [the others](secret-servers.md):

- `backup` is its only mode: it creates a name the app does not have and never replaces one it has.
- `safix-to-fly`, `fly-to-safix` and `two-way` are refused at evaluation and again when a run starts.
- `safix audit fly` reports whether each name exists and never that the values agree.

## Before you start

You need `curl` 8.3.0 or later and a Fly token in `FLY_API_TOKEN`.
safix never logs in to Fly.
Use a token that reaches one app and expires, rather than the token of your own login:

```console
$ export FLY_API_TOKEN="$(fly tokens create deploy --app web-production --expiry 1h)"
```

A session made with `fly auth login` alone is not enough, because only `flyctl` can read it.

## Declare a mapping

A mapping names the app and the secret's name, which is the environment variable the app reads.

```nix
{
  flake.safix.fly.mappings.database = {
    mode = "backup";
    safix = {
      user = "alice";
      name = "db-password";
    };
    fly = {
      app = "web-production";
      name = "DATABASE_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#fly"
[fly.mappings.database]
mode = "backup"
safix = { user = "alice", name = "db-password" }
fly = { app = "web-production", name = "DATABASE_PASSWORD" }
```

```console
$ safix audit fly
$ safix sync fly database
```

The first `sync` creates the secret.
From then on the name exists, so every later `sync` of that mapping is refused with `safix::secret_store_name_exists` and exits 1, whether or not the values are the same: safix cannot tell.
Remove the mapping once the secret is created, or keep it and run `safix audit fly` to watch that the name is still there.

## What an audit says

| The report | What it means |
| --- | --- |
| `diverged` | safix holds a value and the app has no secret by that name; `safix sync fly` creates it |
| `unjudgeable`, with `safix::secret_store_name_exists` | The app has a secret by that name, and safix cannot compare its value |
| `agreeing` | Neither side holds a value yet |
| `lingering` | A secret of an app some mapping names, which no mapping declares |

An audit exits 1 for an existing name as well as for an absent one, because a report of agreement would be a claim safix cannot make.
Fly prints a digest beside each name and calls it a short fingerprint of the value, without documenting how it is computed, so safix does not compare it with anything.

## Making the app see the secret

Creating a secret does not change what a running Machine sees.
Fly's API document says a created secret raises the app's secrets version, and that a Machine is guaranteed to see it when it is created or updated with `min_secrets_version` at that version; for the endpoints that set a secret it says that running Machines do not pick up the change on their own.
So a secret safix creates is staged, as `fly secrets set --stage` leaves one, and the app needs a deploy:

```console
$ fly secrets sync --app web-production
$ fly secrets deploy --app web-production
```

`flyctl` remembers the secrets version it last wrote itself, and `fly secrets sync` brings that record up to the version safix's create made.
`fly secrets deploy` restarts the app's running Machines; `fly deploy` serves as well.
safix runs neither.

## Replacing a value

After a rotation safix does not carry the new value to Fly, and the app keeps the old one.
Replace it yourself:

```console
$ safix get db-password | fly secrets set DATABASE_PASSWORD=- --app web-production --stage
$ fly secrets deploy --app web-production
```

`NAME=-` makes `flyctl` read the value from standard input, so it is in no argument vector.
This overwrites whatever Fly holds without asking, including a value somebody else set, and `flyctl` 0.4.123 removes white space from both ends of what it reads.
safix does not track what this command wrote.

## How a value travels

safix calls Fly's [Machines API](https://docs.fly.io/api/machines/secrets/create-or-update-secret) with `curl` rather than running `flyctl`, because `fly secrets set` and `fly secrets import` replace an existing secret silently and no command of `flyctl` 0.4.123 reaches the API's create that does not.
That endpoint is `POST /v1/apps/{app}/secrets/{name}/create`, "Create a secret without replacing an existing value", which answers 409 where the name exists.

`curl` is always run as `curl --disable --config -`, and everything else is in the configuration it reads on standard input:

- The value is in the request body there, as a JSON string, and nowhere else.
- The token is not there.
  The configuration says `variable = "%FLY_API_TOKEN"`, which makes `curl` itself import the variable from the environment it inherits, and `expand-header`, which places it in the `Authorization` header.
  safix never looks the token up, so it is in no argument vector, no file and no message of safix's.
  It is in the environment you exported it to, as it is for `flyctl`.
- `--disable` keeps a `curlrc` of yours from adding an option, such as one that turns off certificate verification or logs the request.

Both options arrived in `curl` 8.3.0, and an older one is refused with `safix::secret_store_client_too_old` before it is given a request.
The host is `https://api.machines.dev` and nothing changes it.

A value that is empty, is not UTF-8 or holds a NUL byte is refused before anything is sent: Fly stores text, refuses an empty value, and hands a secret to the app as an environment variable, which cannot hold a NUL byte.
Any other value is sent exactly, trailing newline included.

## Another writer

safix lists the app's names first and creates only a name that is absent.
If another writer creates the name in between, Fly refuses safix's create and their value stays; the run reports `safix::secret_store_name_exists` and says that the name appeared after the listing.
Only the status 409 is read that way.
After any other failure of a create safix sends Fly no further create in that run and reports the status, without the text of the answer, which can carry the value.
If the connection broke, the secret may have been created all the same; `safix audit fly` shows whether the name is there.

Fly limits a caller to one request a second for each action on an app, so a run that creates several secrets in one app waits a second between them.

A listing can lag behind a very recent write.
A name missing from it for that reason is still refused by the create.

No mode of safix deletes a Fly secret.

## What was observed

None of this has been run against Fly.
It rests on the Machines API's own [OpenAPI document](https://docs.fly.io/api/machines/openapi.json), version 1.0 as last modified on 2026-12-21, on [Working with the Machines API](https://docs.fly.io/machines/api/working-with-machines-api), both read on 2026-12-25, and on the source of `flyctl` 0.4.123.
The tests run safix against a stand-in that answers as that document says, and hold the configuration safix writes to a real `curl` 8.22.0 over loopback.
