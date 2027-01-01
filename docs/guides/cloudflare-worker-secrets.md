---
title: "Staging a Cloudflare Worker's secret"
---

> **Experimental:** `cloudflare-worker`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to give one Cloudflare Worker a secret it does not have yet, without deploying anything.
At the end a mapping names both sides, `safix sync cloudflare-worker` makes a new version of the Worker with the secret in it, you deploy that version when you choose, and `safix audit cloudflare-worker` tells you whether the secret is deployed, waiting in a version, or nowhere.

These are the Worker's own secrets, the ones `wrangler secret put` writes and the Worker reads as `env.<NAME>`.
A secret several Workers share belongs in [Cloudflare Secrets Store](cloudflare-secrets-store.md), which is another target.

Cloudflare never returns a stored value, so `backup` is the only mode: it adds a name the Worker does not have and never replaces one it has.
`safix-to-cloudflare-worker`, `cloudflare-worker-to-safix` and `two-way` are refused at evaluation and again when a run starts.

The secrets endpoint `wrangler secret put` calls replaces a value unconditionally and deploys the result at once.
safix never calls it: it adds the secret to a new version, checks what the new version was built from, and leaves the deployment to you.

## Before you start

You need `curl` 8.3.0 or later and a Cloudflare API token in `CLOUDFLARE_API_TOKEN` with the Workers Scripts Edit permission; Workers Scripts Read is enough for an audit.
safix never logs in to Cloudflare, and a session made with `wrangler login` is not enough by itself, because safix does not read it.

The Worker has to exist and its latest version has to be the only one deployed.
safix refuses anything else, because the new version is built on the latest one, and deploying it would put into service whatever the latest one contains.

## Declare a mapping

```nix
{
  flake.safix.cloudflareWorker.mappings.database = {
    mode = "backup";
    safix = {
      user = "alice";
      name = "db-password";
    };
    cloudflareWorker = {
      account = "985e105f4ecef8ad9ca31a8372d0c353";
      worker = "web-production";
      name = "DATABASE_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#cloudflare-worker"
[cloudflare-worker.mappings.database]
mode = "backup"
safix = { user = "alice", name = "db-password" }

[cloudflare-worker.mappings.database.cloudflare-worker]
account = "985e105f4ecef8ad9ca31a8372d0c353"
worker = "web-production"
name = "DATABASE_PASSWORD"
```

`worker` is the script's name; a Wrangler environment's Worker has the environment in its name, such as `web-production`.

## Stage and deploy

```console
$ safix audit cloudflare-worker
$ safix sync cloudflare-worker database
$ wrangler versions deploy <version-id>@100 --name web-production
```

`sync` reports the version it made and prints the last command with the version's id filled in.
Until you run it, the Worker keeps serving what it served.
Several secrets for one Worker in one run become one version each, every one built on the one before, and the command names the last, which holds them all.

Staging has two costs until the version is deployed:

- `wrangler secret put` and `wrangler secret delete` are refused for this Worker, with code 10215, because its latest version is not the deployed one.
  safix refuses the Worker for the same reason, so a second `sync` before the deployment stages nothing.
- The next upload of the Worker inherits the secret, so an ordinary `wrangler deploy` puts it into service too.

If you decide against the secret, run `wrangler versions secret delete DATABASE_PASSWORD --name web-production`, which makes one more version without it, and deploy that one.
safix deletes neither versions nor secrets.

## What an audit says

| The report | What it means |
| --- | --- |
| `diverged` | safix holds a value and neither the deployed version nor the latest one has the name; `safix sync cloudflare-worker` stages it |
| `unjudgeable`, with `safix::secret_store_name_exists` | The deployed version has a secret by that name, and safix cannot compare its value |
| `unjudgeable`, with `safix::worker_secret_staged` | Only a version nobody has deployed has the secret; the report names the version |
| `unjudgeable`, with `safix::worker_binding_exists` | The Worker has a binding of another kind by that name, such as a plain-text variable |
| `agreeing` | Neither side holds a value yet |
| `lingering` | A secret of a Worker some mapping names, which no mapping declares |

An audit reads the deployed versions and the latest one, not every version of the Worker's history.
It exits 1 for a name that exists as well as for an absent one, because a report of agreement would be a claim safix cannot make.

## What is checked, and what a conflict means

Cloudflare offers no way to say which version a change must be built on, so safix checks afterwards:

1. The latest version is the only one deployed, at 100%, and holds nothing by the name. safix reads this again just before it sends the change.
2. The change goes to the latest version without asking for a deployment.
3. The new version is read by its id. Its number has to be the next one after the version safix read, and it has to have that version's bindings, plus the name as a secret.
4. The Worker's list of versions has to show the same number and nothing in between, and the deployment has to be the one safix started from.

When one of the last two does not hold, the run is refused with `safix::worker_stage_conflict`, which names the version and tells you not to deploy it: it may contain another writer's change, or lack one.
Nothing was deployed, and nothing further is sent for that Worker.

When Cloudflare does not answer, or the list does not show the version in time, the run is refused with `safix::worker_stage_unconfirmed`, because safix cannot say whether the version is what it should be.
The list has been reported to run minutes behind, so safix waits for it for up to five and a half minutes, once for each Worker, and says on standard error that it is waiting.
`safix audit cloudflare-worker` shows later whether the secret was staged.

## Replacing a value

After a rotation safix does not carry the new value to the Worker, and the Worker keeps the old one.
Stage the replacement yourself:

```console
$ safix get db-password | wrangler versions secret put DATABASE_PASSWORD --name web-production
```

`wrangler` reads the value from standard input when that is not a terminal, so it is in no argument vector.
This makes a new version without deploying it, replaces the value there without asking, and removes white space from the end of the value, a trailing newline included.
safix does not track what this command wrote.

## How a value travels

safix calls Cloudflare's API with `curl`, run as `curl --disable --config -`, as it does [for Fly.io](fly-secrets.md#how-a-value-travels): the value is in the request body `curl` reads on standard input, and `curl` itself imports the token from `CLOUDFLARE_API_TOKEN`, so safix never looks it up.
The host is `https://api.cloudflare.com` and nothing changes it.
An empty value and a value that is not UTF-8 are refused before anything is sent.
Any other value is sent exactly, trailing newline included.

Anybody who can deploy the Worker can deploy code that prints the secret.

## Workers for Platforms and Pages

A Worker in a dispatch namespace and a Pages project have secrets too, and no target.
Cloudflare's API offers versions of neither: a dispatch namespace's script takes a secret through an unconditional replacement, and a Pages project takes one through an edit of the project's settings.
Neither has a request that fails where the name exists, nor a separate version to check before it is used, so safix could not keep from overwriting a secret there.

## What was observed

None of this has been run against Cloudflare.
It rests on Cloudflare's published API schema and Workers pages and on the source of `wrangler`, read on 2026-12-28, and the tests run safix against a stand-in that answers as they say.
What only the service can show, and what safix does if it is otherwise:

| Taken from the documentation | If it is not so |
| --- | --- |
| A change sent to `latest` keeps the version's other bindings | The new version's bindings differ, and the run is a conflict |
| The new version's number is the next one, and another writer's version in between takes a number | A gap is a conflict; a race that left no trace in the numbers, the bindings, the list or the deployment would go unnoticed |
| A change that asks for no deployment deploys nothing | The deployment differs from the one safix started from, and the run is a conflict; the version is then already in service |
| The list of versions catches up within the wait | The run is unconfirmed, never a success |
| Deploying the version needs no further option | `wrangler` says so when you run the command |
| A refused token is answered 401 or 403 | The status and the code are reported as an error, and nothing is read as absent |
