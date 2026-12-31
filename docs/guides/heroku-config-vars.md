---
title: "Syncing with Heroku config vars"
---

> **Experimental:** `heroku`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a declared entry and a config var of a Heroku app from drifting apart.
At the end a mapping names both sides, `safix audit heroku` tells you whether they agree, and `safix sync heroku` converges the one that has not moved.
The modes, the two-way memory and the report are the ones [Syncing to password managers](syncing-password-managers.md) describes; this page covers what differs for Heroku.

**A sync that writes restarts the app.**
Heroku makes a new release for each change to an app's config vars and restarts its dynos.
safix sets every mapped var of one app in one change, so a run restarts an app once however many of its vars moved, and an app whose vars agree is not touched.
A `two-way` mapping that takes Heroku's value is the exception: it records the agreement in the app, which is a change and a restart of its own.

## Before you start

You need `curl` 8.3.0 or later and a Heroku token in `HEROKU_API_KEY`.
safix never signs in to Heroku.
With the Heroku CLI signed in, this gives you one:

```console
$ export HEROKU_API_KEY="$(heroku auth:token)"
```

That is the token of your own login and reaches everything you do.
For CI, make one with `heroku authorizations:create` and an expiry.

## Declare a mapping

A mapping names the app, by name or id, and the config var.

```nix
{
  flake.safix.heroku.mappings.database = {
    mode = "safix-to-heroku";
    safix = {
      user = "alice";
      name = "db-password";
    };
    heroku = {
      app = "web-production";
      name = "DATABASE_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#heroku"
[heroku.mappings.database]
mode = "safix-to-heroku"
safix = { user = "alice", name = "db-password" }
heroku = { app = "web-production", name = "DATABASE_PASSWORD" }
```

```console
$ safix audit heroku
$ safix sync heroku database
```

| Mode | What it does |
| --- | --- |
| `safix-to-heroku` | The var follows safix |
| `heroku-to-safix` | safix follows the var, through the write path a hand-set value takes; the app is not changed |
| `two-way` | Whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is set where the app has no such var, and one that differs is reported, never replaced |

A name beginning with `HEROKU_` or `__` is refused at evaluation, because Heroku reserves both.
A var an add-on manages cannot be changed through this API; map it with `heroku-to-safix`.

## How a change is kept from replacing somebody else's

Heroku's reference says that a request can carry `If-Match` with the `ETag` of an earlier answer, and that Heroku answers 412 where the resource has changed since.
It says so for the API as a whole, and shows no example for config vars; that Heroku enforces it there has not been observed.
So safix sends the condition and does not rely on it:

1. safix reads the number of the app's newest release, and then the vars once more.
   A var that is no longer what this run compared is refused with `safix::store_moved` and left out of the change; the others go on.
2. safix sends the change on the condition of that read's `ETag`.
   412 is refused with `safix::store_moved` for every var of the change, whichever var of the app somebody else changed.
3. safix reads the newest release again.
   One release more is its own.
   Where there are more, it reads each of them, and a mapped var that held another value there, or was absent, is a change of somebody else's that safix replaced.
   That is reported as `safix::store_write_contested`, naming the release that still has the value.
4. safix reads every var it set back and compares it.

If Heroku ignored the condition, a change somebody made in the moment between steps 1 and 2 would be replaced; step 3 finds it, and the release still holds their value.
After a change that failed step 3 or 4 the run makes no other to that app.
safix never sends a change a second time; run `sync` again, and it compares against what is there now.

Heroku refuses or takes a change as a whole.
One var it refuses, such as one an add-on manages, keeps the others of that app from being set too, and each mapping reports the refusal; name the mappings you want in `safix sync heroku <mapping>` to leave it out.

To see the value a release kept:

```console
$ heroku releases:info v42 --app web-production --shell
```

It prints every config var of that release on your screen.

## What a read brings along

Heroku has no request for one config var: a read returns every var of the app.
safix keeps the answer in memory, takes the mapped names from it, wipes it, and never prints the name or value of another var.
For the same reason a report names no var that no mapping declares.

Every release keeps the vars it had, so after a rotation the old value stays readable to anyone who may read the app's releases.
Revoke it where it was used.

## The companion of a two-way mapping

A two-way mapping keeps its last agreement in a config var beside the mapped one, `<NAME>_SAFIX_SYNC_STATE`.
It holds a salted, slow hash of the agreed value, and not the value.
The app gets it in its environment, as it gets every config var; use a one-way mode where that is unwanted.
A push sets the value and the companion in one change.
A pull sets the companion alone, once for each such mapping, and restarts the app for it.

## How a value travels

safix calls [the Platform API](https://devcenter.heroku.com/articles/platform-api-reference) with `curl`, because `heroku config:set` takes a value only in its argument vector.
`curl` is always run as `curl --disable --config -`, as it is [for Fly.io](fly-secrets.md#how-a-value-travels): the value is in the request body `curl` reads on standard input, and `curl` itself imports the token from `HEROKU_API_KEY`, so safix never looks it up.
The host is `https://api.heroku.com` and nothing changes it.

An empty value, a value that is not UTF-8 and a value holding a NUL byte are refused before anything is sent.
Any other value is sent exactly, a trailing newline included.
Heroku keeps at most 64 kB of names and values for one app.

No mode removes a config var.

## What was observed

None of this has been run against Heroku.
It rests on the Platform API reference and the page on config vars, both read on 2026-12-28.
The target tests use a stand-in for `curl` and the service.
Separate tests run the shared HTTP transport with real `curl` on loopback.

What only Heroku can show, and what happens if it is otherwise:

| Assumption | If it is wrong |
| --- | --- |
| A change to config vars honours `If-Match` | A change somebody makes in the moment between safix's last read and its change is replaced, reported as `safix::store_write_contested`, and kept by the release that is named |
| A change makes exactly one release, listed when the change is answered | The vars are set, and the run reports them as `safix::store_write_contested` |
| A release keeps the config vars the app had | A replaced value is not found where nobody else's release came between; where one did, the run reports `safix::store_write_contested` |

## Refusals

| Code | When |
| --- | --- |
| `safix::secret_store_signed_out` | `HEROKU_API_KEY` is not set, or Heroku refuses it |
| `safix::secret_store_command_failed` | Heroku refused a read or a change; the status and Heroku's word for it are named |
| `safix::store_unusable` | Heroku lists the var and gives no text for it, which is not read as a var that is not there |
| `safix::store_moved` | A config var of the app changed after this run read it, and nothing was set |
| `safix::store_write_refused` | Heroku gave no `ETag` to make the change conditional on, or an earlier change of the run was contested |
| `safix::store_write_contested` | The change was made, and replaced another writer's or could not be shown not to have |

[Refusal codes](../reference/refusals.md#registered-store-targets) has the remedies.
