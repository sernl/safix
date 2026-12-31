---
title: "Copying a value into Cloudflare Secrets Store"
---

> **Experimental:** `cloudflare`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to copy a declared entry into Cloudflare Secrets Store as a secret the store does not have yet, and how to replace it later yourself.
At the end a mapping names both sides, `safix sync cloudflare` creates the secret once, and `safix audit cloudflare` tells you whether the name is there.

Secrets Store is the account-level store that Workers, AI Gateway and other Cloudflare services bind to.
It is not the same as a Worker's own secrets, the ones `wrangler secret put` writes; [the last section](#a-workers-own-secrets) covers those, which have a target of their own.

Cloudflare never returns a stored value.
safix therefore cannot compare the value Cloudflare holds with its own, pull it, or tell which side changed, and this target does less than [the others](secret-servers.md):

- `backup` is its only mode: it creates a name the store does not have and never replaces one it has.
- `safix-to-cloudflare`, `cloudflare-to-safix` and `two-way` are refused at evaluation and again when a run starts.
- `safix audit cloudflare` reports whether each name exists and never that the values agree.

## Before you start

You need `curl` 8.3.0 or later and a Cloudflare API token in `CLOUDFLARE_API_TOKEN` with the Account Secrets Store Edit permission; Account Secrets Store Read is enough for an audit.
safix never logs in to Cloudflare, and a session made with `wrangler login` is not enough by itself, because safix does not read it.

You also need the ids of the account and of the store, which these commands print:

```console
$ wrangler whoami
$ wrangler secrets-store store list --remote
```

## Declare a mapping

```nix
{
  flake.safix.cloudflare.mappings.database = {
    mode = "backup";
    safix = {
      user = "alice";
      name = "db-password";
    };
    cloudflare = {
      account = "985e105f4ecef8ad9ca31a8372d0c353";
      store = "023e105f4ecef8ad9ca31a8372d0c353";
      name = "DATABASE_PASSWORD";
      scopes = [ "workers" ];
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#cloudflare"
[cloudflare.mappings.database]
mode = "backup"
safix = { user = "alice", name = "db-password" }

[cloudflare.mappings.database.cloudflare]
account = "985e105f4ecef8ad9ca31a8372d0c353"
store = "023e105f4ecef8ad9ca31a8372d0c353"
name = "DATABASE_PASSWORD"
scopes = ["workers"]
```

`scopes` names the Cloudflare services that may use the secret, and is `[ "workers" ]` unless you say otherwise.
safix sets it when it creates the secret and neither changes nor compares it afterwards.

```console
$ safix audit cloudflare
$ safix sync cloudflare database
```

The first `sync` creates the secret.
From then on the name exists, so every later `sync` of that mapping is refused with `safix::secret_store_name_exists` and exits 1, whether or not the values are the same: safix cannot tell.
Remove the mapping once the secret is created, or keep it and run `safix audit cloudflare` to watch that the name is still there.

## What an audit says

| The report | What it means |
| --- | --- |
| `diverged` | safix holds a value and the store has no secret by that name; `safix sync cloudflare` creates it |
| `unjudgeable`, with `safix::secret_store_name_exists` | The store has a secret by that name, and safix cannot compare its value |
| `agreeing` | Neither side holds a value yet |
| `lingering` | A secret of a store some mapping names, which no mapping declares |

An audit exits 1 for an existing name as well as for an absent one, because a report of agreement would be a claim safix cannot make.

## Making a Worker see the secret

Creating a secret gives it to no Worker.
A Worker reads it through a Secrets Store binding that names the store and the secret, declared under `secrets_store_secrets` in its Wrangler configuration, and sees it once it is deployed with that binding; [Cloudflare's page on the binding](https://developers.cloudflare.com/secrets-store/integrations/workers/) has the steps.
Cloudflare answers a create with the status `pending`, and the secret becomes `active` shortly after; a deploy that binds it before then may be refused.
safix waits for neither.

## Replacing a value

After a rotation safix does not carry the new value to Cloudflare, and the store keeps the old one.
Replace it yourself, by the secret's id:

```console
$ wrangler secrets-store secret list <store-id> --remote --per-page 100
$ safix get db-password | wrangler secrets-store secret update <store-id> --secret-id <secret-id> --remote
```

`wrangler` 4.156.0 reads the value from standard input when that is not a terminal, so it is in no argument vector.
This overwrites whatever the store holds without asking, for every service bound to the secret, and `wrangler` removes white space from the end of the value, a trailing newline included.
safix does not track what this command wrote.

## How a value travels

safix calls [Cloudflare's API](https://developers.cloudflare.com/api/resources/secrets_store/subresources/stores/subresources/secrets/methods/create) with `curl` rather than running `wrangler`, which sends the same request but removes trailing white space from the value and prints names only as a table for people.

`curl` is always run as `curl --disable --config -`, as it is [for Fly.io](fly-secrets.md#how-a-value-travels): the value is in the request body `curl` reads on standard input, and `curl` itself imports the token from `CLOUDFLARE_API_TOKEN`, so safix never looks it up.
The host is `https://api.cloudflare.com` and nothing changes it.

An empty value and a value that is not UTF-8 are refused before anything is sent.
Any other value is sent exactly, trailing newline included.
Cloudflare refuses one longer than 65,536 bytes.

## Another writer

safix lists the store's names first and creates only a name that is absent.
Creating and changing are separate requests in this API: a create is a `POST` of a name, a change is a `PATCH` of a secret's id, and safix sends only the first.
If another writer creates the name in between, Cloudflare refuses safix's create and their value stays; the run reports `safix::secret_store_name_exists` and says that the name appeared after the listing.

Cloudflare's API reference does not say how that refusal is answered.
People who met it report status 400 with the error `secret_name_already_exists`, code 1003 ([one report](https://github.com/notationlabs/notation/pull/124), [another](https://github.com/wildbitca/provider-upjet-cloudflare/pull/44)), and only that error is read as a name that exists.
After any other failure of a create safix sends Cloudflare no further create in that run and reports the status and the error codes, without the text of the answer.
If the connection broke, the secret may have been created all the same; `safix audit cloudflare` shows whether the name is there.

No mode of safix deletes a secret from the store.

## What was observed

None of this has been run against Cloudflare.
It rests on Cloudflare's API reference, version 4.0.0, and its Secrets Store pages, on the source of `wrangler` 4.156.0, and on the two reports above, all read on 2026-12-26.
The tests run safix against a stand-in that answers as they say, and hold the configuration safix writes to a real `curl` 8.22.0 over loopback.

## A Worker's own secrets

The secrets `wrangler secret put` writes belong to one Worker and are another store, with a target of their own: `safix sync cloudflare-worker` adds a secret the Worker does not have to a new version and leaves deploying it to you.
[Staging a Cloudflare Worker's secret](cloudflare-worker-secrets.md) is the guide.

safix does not use [the endpoint `wrangler secret put` calls](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/methods/update), because it replaces a secret unconditionally and deploys the result at once.
You can compose the two commands yourself:

```console
$ safix get db-password | wrangler secret put DATABASE_PASSWORD --name web-production
```

`wrangler` 4.156.0 reads the value from standard input when that is not a terminal, so it is in no argument vector.
What this command does is yours to weigh:

- It overwrites the secret without asking, whoever set it, and safix does not track it: no rotation reaches it.
- `wrangler` removes white space from the end of the value, a trailing newline included.
- It creates a new version of the Worker with the secret in it, and deploys it.
- If no Worker has that name, `wrangler` creates an empty one and adds the secret to it, without asking when its input is a pipe; check the name first with `wrangler secret list --name web-production`.

This was read in `wrangler` 4.156.0's source and Cloudflare's API reference on 2026-12-25, and not run against Cloudflare.
