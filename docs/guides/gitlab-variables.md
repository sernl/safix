---
title: "Syncing with GitLab CI/CD variables"
---

> **Experimental:** `gitlab`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to copy a declared entry into a GitLab CI/CD variable that is not there yet, and how to take one from GitLab into safix.
At the end a mapping names both sides, `safix sync gitlab` creates or reads the variable, and `safix audit gitlab` tells you whether the two still agree.

GitLab refuses to create a variable whose key and environment scope are taken, and gives a value back to whoever may manage it.
It has no way to change a value only if nobody else has, and it keeps no earlier value.
So this target serves two modes:

| Mode | What it does |
| --- | --- |
| `backup` | Creates the variable where there is none; one that is there is compared and never replaced |
| `gitlab-to-safix` | safix takes GitLab's value, through the write path a hand-set value takes |

`safix-to-gitlab` and `two-way` are refused at evaluation and again when a run starts.
Between safix's last look and its write another person could save a new value, GitLab would replace it without a word, and nobody could get it back.

## Before you start

You need `curl` 8.3.0 or later and a GitLab access token in `GITLAB_TOKEN`.
safix never signs in to GitLab.
A project or group access token with the `api` scope, a role that may manage CI/CD variables and a near expiry date reaches less than a token of your own:

```console
$ read -rs GITLAB_TOKEN && export GITLAB_TOKEN
```

## Declare a mapping

A mapping names a project or a group, the variable's key, and its environment scope.

```nix
{
  flake.safix.gitlab = {
    address = "https://gitlab.example.com";
    prefix = "DATABASE_";
    mappings.database = {
      mode = "backup";
      safix = {
        user = "alice";
        name = "db-password";
      };
      gitlab = {
        project = "acme/shop";
        key = "DATABASE_PASSWORD";
        environment = "production";
        protected = true;
        masked = true;
      };
    };
    mappings.deploy = {
      mode = "gitlab-to-safix";
      safix = {
        user = "alice";
        name = "deploy-key";
      };
      gitlab = {
        group = "acme";
        key = "DEPLOY_KEY";
      };
    };
  };
}
```

In a `safix.toml` the same mappings are:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#gitlab"
[gitlab]
address = "https://gitlab.example.com"
prefix = "DATABASE_"

[gitlab.mappings.database]
mode = "backup"
safix = { user = "alice", name = "db-password" }
gitlab = { project = "acme/shop", key = "DATABASE_PASSWORD", environment = "production", protected = true, masked = true }

[gitlab.mappings.deploy]
mode = "gitlab-to-safix"
safix = { user = "alice", name = "deploy-key" }
gitlab = { group = "acme", key = "DEPLOY_KEY" }
```

- `address` is `https://gitlab.com` unless you say otherwise, and has to begin with `https://`.
  `curl` trusts the certificate authorities your system does; for an instance with one of its own, set `CURL_CA_BUNDLE`.
- `project` is the full path, such as `acme/shop`, or the numeric id, and `group` likewise.
  Use the id where a proxy in front of GitLab refuses the `%2F` in an encoded path.
- `environment` is part of the address.
  The same key can hold another value in each scope, and `production` and `*` are two variables.
  It is `*`, every environment, unless you say otherwise.
- `prefix` is where a report looks for variables no mapping declares, in the projects and groups your mappings name; without it nothing is listed.

```console
$ safix audit gitlab
$ safix sync gitlab database
```

## What a variable is created as

`protected` gives the variable only to jobs on protected branches and tags, and `masked` hides its value in job logs.
`hidden` masks it and also keeps GitLab from ever showing it again.
safix sets the three when it creates the variable and neither changes nor compares them afterwards.

The variable is always created raw, so GitLab does not replace `$OTHER` inside the value.
A pull takes the stored text, references unexpanded.

GitLab masks only a value of at least 8 characters without white space.
safix refuses any other value for a `masked` or `hidden` mapping before it sends anything, a value with a final newline included.

## Hidden variables

GitLab returns no value for a hidden variable, to safix or to anybody.
So a run reports that it created one, and nothing after that reports that it agrees:

- `safix audit gitlab` calls it `unjudgeable`.
- Every later `sync` of the mapping is refused, because the variable is there and safix replaces none.
  Remove the mapping once the variable is created, or keep it and audit that the variable is still there.
- `gitlab-to-safix` with `hidden` is refused at evaluation, and a hidden variable met by a pull is refused when the run reads it.

## Changing a value

After a rotation safix does not carry the new value to GitLab.
`safix audit gitlab` reports the mapping as `diverged`, and `sync` reports a conflict and writes nothing.
Change the value in **Settings > CI/CD > Variables**, or delete the variable there and run `safix sync gitlab`, which creates it with the new value.
A job that starts between those two steps does not get the variable.

## How a value travels

safix calls [GitLab's API](https://docs.gitlab.com/api/project_level_variables/) with `curl`, always run as `curl --disable --config -`, as it is [for Fly.io](fly-secrets.md#how-a-value-travels): the value is in the request body `curl` reads on standard input, and `curl` itself imports the token from `GITLAB_TOKEN`, so safix never looks it up.
A read asks for one variable by key and scope.
Only a listing under `prefix` returns others; safix takes their keys and scopes from it and wipes the rest.
On an instance with audit events, a read of a variable through the API is recorded there.

An empty value, a value that is not UTF-8 and a value holding a NUL byte are refused before anything is sent.
Any other value is sent exactly, a trailing newline included, and read back.

## Another writer

If another writer creates the variable after safix looked, GitLab refuses safix's create and their value stays.
The run reports `safix::store_moved`; run `sync` again, and it compares against what is there now.

A read that fails is never taken for an absent variable.
GitLab answers 404 for a project the token cannot see as well as for a missing variable, and only its message for the second is read as absence.
A listing under `prefix` that breaks off on any page names no variable at all, because a part would look like the whole.

No mode of safix changes or deletes a GitLab variable.

## What GitLab can leave out

GitLab creates a variable even where it does not act on a parameter.
A release older than 17.4 does not know `hidden`, and a group below the Premium tier has no environment scopes: there a variable declared for `production` reaches the jobs of every environment.
safix compares GitLab's own account of the new variable with your declaration and reports any difference as `safix::store_write_contested`.
The variable exists by then, so delete it in GitLab and treat the value as seen by whoever could read it.
If you are not sure that a group has environment scopes, try the mapping with a value that is not a secret first.

## What was observed

None of this has been run against GitLab.
It rests on the API's documentation and on GitLab's own source, on its default branch as read on 2026-12-28: the two API classes, the variable model with its uniqueness rule, and the masking rule.
The target tests use a stand-in for `curl` and the service.
Separate tests run the shared HTTP transport with real `curl` on loopback.

If the assumption that a taken key is refused were wrong, a create could replace a value.
If GitLab worded that refusal differently, the run would report the status instead, and nothing would be written.

## Refusals

| Code | When |
| --- | --- |
| `safix::store_mode_refused` | The mapping is `safix-to-gitlab` or `two-way` |
| `safix::secret_store_signed_out` | `GITLAB_TOKEN` is not set, or GitLab refuses it |
| `safix::secret_store_command_failed` | GitLab refused a read or a create; the status is named |
| `safix::store_moved` | Another writer created the variable after this run looked |
| `safix::store_write_refused` | The variable is there and hidden or empty, or its value could not be masked |
| `safix::store_write_contested` | The new variable is not what the mapping declares, or did not read back |
| `safix::store_unusable` | The variable is hidden, so its value cannot be compared or pulled |

[Refusal codes](../reference/refusals.md#registered-store-targets) has the remedies.
