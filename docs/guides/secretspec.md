---
title: "Reading safix entries from secretspec"
---

## What this guide is for

secretspec declares which secrets a project needs in `secretspec.toml` and resolves them through providers.
This guide connects a secretspec project to values kept in safix custody, so `secretspec get`, `secretspec check` and `secretspec run` read them.
There are two routes: secretspec's own `sops://` provider pointed at safix's files, and safix as an external provider for `safix://` URIs.
The second is the one to use; the first is described because it works without installing anything, and because its write path damages safix's files.

Either way, a value secretspec reads leaves safix's custody: secretspec holds it in memory, may cache it, and hands it to the command it runs.
safix records the read in your access log and has no say over what happens next.

## Route one: secretspec's sops provider, read only

secretspec 0.21 and later ship a `sops://<path>` provider that decrypts a SOPS document with the sops binary on your `PATH`.
Pointed at a safix file, it reads keys at the document's root:

```toml
[providers]
mine = "sops://secrets/safix/users/alice/secrets.yaml"

[profiles.default.defaults]
providers = ["mine"]

[profiles.default]
API_TOKEN = { description = "read from the root key of alice's file" }
DB_PASSWORD = { description = "a safix entry with a hyphen", ref = { item = "db-password" } }
```

Use it only to read, and know its limits.

- A write through it corrupts safix's custody: `secretspec set API_TOKEN` stores the value under a nested `probe: default: API_TOKEN:` mapping inside the safix file, where safix does not look, and later secretspec reads shadow the root key safix maintains.
- It refuses safix's binary documents and age files, and reads nothing from a vault repository.
- It runs whichever `sops` is first on your `PATH`, not the pinned one safix runs, and nothing is recorded in safix's access log.

## Route two: safix as secretspec's provider

### Register the endpoint

On NixOS, enable the system claim:

```nix
{
  safix.secretspecProvider.enable = true;
}
```

With home-manager, the same option writes the claim for one user.
Without either, register by hand, once, with the `safix` you will keep using:

```sh
safix provider register
```

This writes `safix.secretspec.json` into secretspec's `providers.d` directory, `$XDG_CONFIG_HOME/secretspec/providers.d` or `~/.config/secretspec/providers.d`: the absolute path of `safix` and the variables the endpoint reads, such as `SOPS_AGE_KEY_FILE`, `SAFIX_REASON` and the variables coding-agent detection reads.
secretspec hands the endpoint only those and its own base set, never your whole environment.
Run it again after the `safix` executable moves; an identical claim is left as it is.

### Allow the repository

The endpoint serves only repositories whose root you listed:

```console
$ safix provider allow ~/src/my-project
allowed /home/alice/src/my-project
```

The list is `$XDG_CONFIG_HOME/safix/provider-roots`, one resolved path per line, and the endpoint refuses it unless it is a regular file you own that nobody else can write.
A directory that does not exist is refused.
A `secretspec.toml` anybody committed cannot point secretspec at a repository you did not choose.
`safix provider revoke ~/src/my-project` takes it off the list.

### Name the provider in the manifest

```toml
[project]
name = "my-project"
revision = "1.0"

[providers]
safix = "safix://alice"

[profiles.default.defaults]
providers = ["safix"]

[profiles.default]
API_TOKEN = { description = "the API token" }
DATABASE_URL = { description = "the database", ref = { item = "database_url" } }
```

`safix://alice` reads entries alice holds; `safix://` reads the default holder, the one `safix get` would pick.
Keep `secretspec.toml` in the repository safix declares in: the endpoint reads the declarations of the repository holding the manifest's directory.

A key is found by convention: the safix entry in the same profile whose variable is the key, as `safix run` would deliver it.
A `ref = { item = "<entry>" }` names a safix entry directly.
`project` must match `[project] name` where safix declares one, and a profile other than `default` must be one safix declares.

### What you get back

- A key nothing declares, or an entry with no value yet, is not found, and secretspec falls back or reports it missing.
- An entry declared for someone else is a permission error, not a missing value.
- Values must be UTF-8 text, because the protocol carries text; store a binary value base64-encoded and declare `encoding = "base64"` in secretspec.
- Multi-line values come back intact.
- `secretspec set`, `generate = true` and `secretspec import` into safix are refused: write with `safix set`, `safix import` or `safix generate`, which keep the policy, the history and the review.

### Reasons and the access log

Every value the endpoint decrypts is recorded in your access log with verb `provider`, with the reason secretspec passes in the session (`SECRETSPEC_REASON` or its prompt), or else `SAFIX_REASON`.
In a coding-agent session a read needs the reason secretspec passes: `SAFIX_REASON` alone does not satisfy the requirement there, as it does not for `safix run`, and the read is refused and recorded as refused.
A presence check (`secretspec check`) decrypts nothing and records nothing.

### Things that make a read slow or fail

- A flake-declared repository evaluates nix on the first read of a session; a `safix.toml` repository does not.
- A hardware identity needs a graphical pinentry, because the endpoint has no terminal.
- The endpoint writes nothing to standard error; a failure reaches secretspec as an error kind with a `safix::` code, and the same read with `safix get` shows the full explanation.
