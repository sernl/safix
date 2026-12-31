---
title: "Copying a value into Vercel environment variables"
---

> **Experimental:** `vercel`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to copy a declared entry into a Vercel project as a sensitive environment variable the project does not have yet, and how to replace it later yourself.
At the end a mapping names both sides, `safix sync vercel` creates the variable once, and `safix audit vercel` tells you whether it is there.

Vercel never returns the value of a sensitive variable once it is created.
safix therefore cannot compare the value Vercel holds with its own, pull it, or tell which side changed:

- `backup` is its only mode: it creates a variable the project does not have and never replaces one it has.
- `safix-to-vercel`, `vercel-to-safix` and `two-way` are refused at evaluation and again when a run starts.
- `safix audit vercel` reports whether each variable exists and never that the values agree.

safix creates sensitive variables and no others, because the other types can be read back by everyone with access to the project's settings.

## Before you start

You need `curl` 8.3.0 or later and a Vercel access token in `VERCEL_TOKEN`, scoped to the team that owns the project.
safix never logs in to Vercel, and a session made with `vercel login` is not enough by itself, because safix does not read it.

A project a team owns is addressed by the team's id, which begins with `team_` and is on the team's settings page.
Leave `team` out for a project of your personal account.

## Declare a mapping

```nix
{
  flake.safix.vercel.mappings.database = {
    mode = "backup";
    safix = {
      user = "alice";
      name = "db-password";
    };
    vercel = {
      project = "web";
      name = "DATABASE_PASSWORD";
      targets = [
        "production"
        "preview"
      ];
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#vercel"
[vercel.mappings.database]
mode = "backup"
safix = { user = "alice", name = "db-password" }

[vercel.mappings.database.vercel]
project = "web"
name = "DATABASE_PASSWORD"
targets = ["production", "preview"]
```

`targets` names the environments the variable is for: `production`, `preview` and `development`, at least one.
`branch` narrows a variable to one Git branch, and is allowed only where `preview` is the one environment; the project has to be connected to a Git repository.

```console
$ safix audit vercel
$ safix sync vercel database
```

The first `sync` creates the variable.
From then on it exists, so every later `sync` of that mapping is refused with `safix::secret_store_name_exists` and exits 1, whether or not the values are the same: safix cannot tell.
Remove the mapping once the variable is created, or keep it and run `safix audit vercel` to watch that it is still there.

## Which variables are the same one

Vercel keeps several variables under one name, for different environments and branches.
safix reads a variable as existing when the project has one of the same name and the same branch, or no branch on either side, for any of the environments the mapping names.
A mapping for `production` and `preview` is therefore refused where the project has the name for `preview` alone; declare the environments that are still free, or remove the other variable.

A variable for one branch and a variable for every branch are two, so either is created beside the other, and on that branch Vercel uses the branch's own.
Two mappings that name one variable for an environment they share are refused at evaluation.

Custom environments cannot be declared.
A variable that belongs to custom environments alone does not stand in the way of a mapping, and is not listed as undeclared.

## What an audit says

| The report | What it means |
| --- | --- |
| `diverged` | safix holds a value and the project has no such variable; `safix sync vercel` creates it |
| `unjudgeable`, with `safix::secret_store_name_exists` | The project has the variable, of whatever type, and safix cannot compare its value |
| `agreeing` | Neither side holds a value yet |
| `lingering` | A variable of a project some mapping names, which no mapping declares |

An audit exits 1 for an existing variable as well as for an absent one, because a report of agreement would be a claim safix cannot make.

Vercel's answer can leave variables out, saying that it hides some from this token or that there are more pages.
safix then judges nothing in that project and creates nothing: an incomplete list does not say that a variable is absent.

## Making a deployment see the variable

A deployment has the variables that existed when it was made.
Redeploy the project after `sync` for the variable to take effect.

## Replacing a value

After a rotation safix does not carry the new value to Vercel, and the project keeps the old one.
Replace it yourself, with the command the refusal prints:

```console
$ safix get db-password | vercel env update DATABASE_PASSWORD --environment production --project web --yes
```

`vercel` reads the value from standard input when that is not a terminal, so it is in no argument vector; `--environment` and `--project` need version 64.6.0 or later.
This overwrites the variable without asking, whoever set it, and safix does not track what it wrote.

## How a value travels

safix calls [Vercel's API](https://vercel.com/docs/rest-api/projects/create-one-or-more-environment-variables) with `curl`, run as `curl --disable --config -`, as it does [for Fly.io](fly-secrets.md#how-a-value-travels): the value is in the request body `curl` reads on standard input, and `curl` itself imports the token from `VERCEL_TOKEN`, so safix never looks it up.
The host is `https://api.vercel.com` and nothing changes it.

An empty value, a value that is not UTF-8 and one with a NUL byte are refused before anything is sent.
Any other value is sent exactly, trailing newline included.
Vercel limits all variables of a deployment together to 64 KB.

The build and every function of a deployment can read the variables of its environment.

## Another writer

safix lists the project's variables first and creates only one that is absent, with a request that never asks Vercel to replace one that exists.
If another writer creates it in between, Vercel refuses safix's create and their value stays; the run reports `safix::secret_store_name_exists` and says that the name appeared after the listing.

Vercel documents one status, 403, both for a variable that exists and for a token that may not create it, so safix reads the error code in the answer:

| The code | What safix reports |
| --- | --- |
| `ENV_CONFLICT` or `ENV_ALREADY_EXISTS` | The variable exists |
| `forbidden` or `not_authorized` | `safix::secret_store_signed_out` |
| Any other, or none | `safix::secret_store_command_failed`, with the status and the code |

After a create that fails for any reason but a name that exists, safix sends Vercel no further create in that run.
If the connection broke, the variable may have been created all the same; `safix audit vercel` shows whether it is there.

A team policy can refuse one value for production and another environment together.
Declare one mapping for each environment, from entries of their own.

No mode of safix deletes a variable.

## What was observed

None of this has been run against Vercel.
It rests on Vercel's OpenAPI document and pages and on the source and issues of its Terraform provider, read on 2026-12-28, and the tests run safix against a stand-in that answers as they say.
What only the service can show, and what safix does if it is otherwise:

| Taken from what was read | If it is not so |
| --- | --- |
| A create without `upsert` is refused where the variable exists | safix creates only what the listing just before did not show, so a replacement would need another writer in between |
| The refusal carries one of the two codes above | The create is an error with the status and the code, and never a success or an absence |
| The listing says whether it is complete | A listing that does not say so is refused, and no mapping of the project is judged |
